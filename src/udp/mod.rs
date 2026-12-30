//! UDP 转发引擎：供 SOCKS5 UDP ASSOCIATE 与 TUN 入站复用，按路由规则走代理出站。

pub mod proxy;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Mutex};

use crate::config::{resolve_host, Proxy};
use crate::core::Core;
use crate::outbound::Target;

/// 回包投递器：SOCKS5 发回客户端 UDP socket，TUN 写回原始 fd。
pub type UdpSink = Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>;
pub type WrapResponse = Arc<dyn Fn(&[u8], &Target) -> Vec<u8> + Send + Sync + 'static>;

enum Upstream {
    Direct {
        upstream: Arc<UdpSocket>,
        dest: SocketAddr,
    },
    Proxied {
        tx: mpsc::UnboundedSender<Vec<u8>>,
    },
}

/// 空闲 UDP 会话超时；超时后释放上游 socket / 中继任务。
const SESSION_IDLE: Duration = Duration::from_secs(60);

/// 每个客户端五元组对应的上游 UDP 会话。
struct Session {
    target: (String, u16),
    upstream: Upstream,
    last_used: Instant,
    /// 会话退出信号。Session 被 drop（空闲过期 / 被同 key 新目标替换 / clear）时
    /// Sender 随之 drop，所有接收任务通过 `changed()` 立即返回 Err 而退出，
    /// 释放上游 socket、缓冲与到代理服务器的连接，不再泄漏。
    /// 本身不被读取：只靠它的 Drop 生效。
    #[allow(dead_code)]
    stop: watch::Sender<bool>,
}

/// 空闲会话扫描间隔。原先每发一个 UDP 包都全表 `retain`，流量大时是 O(包数 × 会话数)。
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// UDP 会话表：按客户端地址隔离上游 socket，保证回包准确投递。
#[derive(Default)]
pub struct UdpSessions {
    map: Mutex<HashMap<SocketAddr, Session>>,
    /// 上次空闲扫描时刻；None 表示下一次 send 时立即扫描。
    last_sweep: std::sync::Mutex<Option<Instant>>,
}

/// 已有会话的发送句柄：锁内取出、锁外发送，避免持锁跨 `.await` 阻塞其他 UDP 包。
enum SendHandle {
    Direct(Arc<UdpSocket>, SocketAddr),
    Proxied(mpsc::UnboundedSender<Vec<u8>>),
}

impl SendHandle {
    async fn send(self, payload: &[u8]) -> anyhow::Result<()> {
        match self {
            SendHandle::Direct(upstream, dest) => {
                upstream.send_to(payload, dest).await?;
            }
            SendHandle::Proxied(tx) => {
                tx.send(payload.to_vec()).ok();
            }
        }
        Ok(())
    }
}

impl UdpSessions {
    pub fn new() -> Self {
        Self::default()
    }

    /// 发送一个 UDP 数据报，并按需启动回包任务。
    ///
    /// `wrap_response` 把上游回包封装成客户端期望的格式；
    /// `sink` 负责把封装后的数据投递给客户端。
    pub async fn send<F>(
        &self,
        core: &Arc<Core>,
        key: SocketAddr,
        sink: UdpSink,
        target: &Target,
        payload: &[u8],
        wrap_response: F,
    ) -> anyhow::Result<()>
    where
        F: Fn(&[u8], &Target) -> Vec<u8> + Send + Sync + 'static,
    {
        let tkey = (target.host.clone(), target.port);
        // 快路径：命中已有会话则锁内只更新时间并取出句柄，发送在锁外完成。
        {
            let mut map = self.map.lock().await;
            self.sweep_locked(&mut map);
            if let Some(s) = map.get_mut(&key) {
                if s.target == tkey {
                    s.last_used = Instant::now();
                    let handle = match &s.upstream {
                        Upstream::Direct { upstream, dest } => {
                            SendHandle::Direct(upstream.clone(), *dest)
                        }
                        Upstream::Proxied { tx } => SendHandle::Proxied(tx.clone()),
                    };
                    drop(map);
                    return handle.send(payload).await;
                }
            }
        }

        let proxy = core.select_proxy_for(target, None).await?;
        let wrap: WrapResponse = Arc::new(wrap_response);
        let (stop_tx, stop_rx) = watch::channel(false);
        let upstream = match &proxy {
            Proxy::Direct { .. } | Proxy::Dns { .. } => {
                let ip = resolve_host(&target.host).await?;
                let dest = SocketAddr::new(ip, target.port);
                let upstream = Arc::new(crate::net::bind_udp_for(dest).await?);
                let up = upstream.clone();
                let t = target.clone();
                tokio::spawn(async move {
                    let mut stop_rx = stop_rx;
                    let mut buf = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            r = up.recv_from(&mut buf) => {
                                let (n, _) = match r {
                                    Ok(v) => v,
                                    Err(_) => break,
                                };
                                sink(wrap(&buf[..n], &t));
                            }
                            // 会话结束：退出并释放 socket 与 64KB 缓冲。
                            _ = stop_rx.changed() => break,
                        }
                    }
                });
                Upstream::Direct { upstream, dest }
            }
            other => match proxy::spawn_proxy_session(
                other.clone(),
                target.clone(),
                sink.clone(),
                wrap.clone(),
                stop_rx,
            )
            .await
            {
                Ok(tx) => Upstream::Proxied { tx },
                Err(e) => {
                    // 代理节点不支持 UDP 中继时直接丢弃，不能回退直连：
                    // 直连既会泄漏流量，又会触发系统 DNS 查询阻塞在 TUN 循环里。
                    tracing::debug!("udp over {} unavailable: {}", other.name(), e);
                    anyhow::bail!("udp over {} unavailable: {e}", other.name());
                }
            },
        };

        let handle = {
            let mut map = self.map.lock().await;
            // 同一客户端端口换了目标：旧会话被替换，其任务随 stop 一起退出。
            map.insert(
                key,
                Session {
                    target: tkey,
                    upstream,
                    last_used: Instant::now(),
                    stop: stop_tx,
                },
            );
            match map.get(&key).map(|s| &s.upstream) {
                Some(Upstream::Direct { upstream, dest }) => {
                    SendHandle::Direct(upstream.clone(), *dest)
                }
                Some(Upstream::Proxied { tx }) => SendHandle::Proxied(tx.clone()),
                None => return Ok(()),
            }
        };
        handle.send(payload).await
    }

    /// 清理空闲会话；按 `SWEEP_INTERVAL` 节流。被移除的 Session 在 drop 时通知各任务退出。
    fn sweep_locked(&self, map: &mut HashMap<SocketAddr, Session>) {
        let mut last = self.last_sweep.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < SWEEP_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
        map.retain(|_, s| s.last_used.elapsed() < SESSION_IDLE);
    }

    pub async fn clear(&self) {
        self.map.lock().await.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::runtime::Handle;

    /// 回归：会话被清理（空闲过期 / clear / 同端口换目标）后，接收任务与 UDP socket
    /// 必须随之退出。此前接收任务在 socket 上永久挂起，每个会话泄漏 1 个任务 + 64KB + 1 个 fd。
    #[tokio::test]
    async fn cleared_session_releases_recv_task() {
        let cfg = crate::config::Config::from_str("mode: direct\n").unwrap();
        let core = Arc::new(Core::new(cfg, None));
        let sessions = UdpSessions::new();
        let metrics = Handle::current().metrics();
        let before = metrics.num_alive_tasks();

        let sink: UdpSink = Arc::new(|_| {});
        let target = Target {
            host: "127.0.0.1".into(),
            port: 9,
        };
        for port in 20000..21000u16 {
            sessions
                .send(
                    &core,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                    sink.clone(),
                    &target,
                    b"ping",
                    |d, _| d.to_vec(),
                )
                .await
                .unwrap();
        }
        assert!(
            metrics.num_alive_tasks() >= before + 1000,
            "每个会话应启动一个接收任务"
        );

        sessions.clear().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(metrics.num_alive_tasks(), before, "清理后接收任务应全部退出");
    }
}
