//! UDP 转发引擎：供 SOCKS5 UDP ASSOCIATE 与 TUN 入站复用，按路由规则走代理出站。

pub mod proxy;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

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
        tx: mpsc::Sender<Vec<u8>>,
    },
}

/// 空闲 UDP 会话超时；超时后释放上游 socket / 中继任务。
const SESSION_IDLE: Duration = Duration::from_secs(60);

/// 过期扫描的节流间隔。
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// 已有会话的发送句柄：从会话表取出后在锁外发送。
enum SendTo {
    Direct(Arc<UdpSocket>, SocketAddr),
    Proxied(mpsc::Sender<Vec<u8>>),
}

impl SendTo {
    async fn send(self, payload: &[u8]) -> anyhow::Result<()> {
        match self {
            Self::Direct(upstream, dest) => {
                upstream
                    .send_to(payload, dest)
                    .await
                    .map(|_| ())
                    .map_err(anyhow::Error::from)
            }
            Self::Proxied(tx) => {
                let _ = tx.try_send(payload.to_vec());
                Ok(())
            }
        }
    }
}

/// 每个客户端五元组对应的上游 UDP 会话。
struct Session {
    target: (String, u16),
    upstream: Upstream,
    last_used: Instant,
    /// 回包任务句柄：会话过期/被替换/清空时 abort，
    /// 不让任务和 65KB 缓冲在会话表删掉后还长期挂着。
    recv_task: Option<tokio::task::AbortHandle>,
}

impl Session {
    fn abort_recv(&self) {
        if let Some(h) = &self.recv_task {
            h.abort();
        }
    }
}

/// UDP 会话表：按客户端地址隔离上游 socket，保证回包准确投递。
#[derive(Default)]
pub struct UdpSessions {
    map: Mutex<HashMap<SocketAddr, Session>>,
    /// 上次过期扫描的时间。
    last_sweep: std::sync::Mutex<Option<Instant>>,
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
        {
            let mut map = self.map.lock().await;
            self.sweep_expired(&mut map);
            if let Some(s) = map.get_mut(&key) {
                if s.target == tkey {
                    s.last_used = Instant::now();
                    let out = match &s.upstream {
                        Upstream::Direct { upstream, dest } => {
                            SendTo::Direct(upstream.clone(), *dest)
                        }
                        Upstream::Proxied { tx } => SendTo::Proxied(tx.clone()),
                    };
                    // 在锁外发送：此前持锁等待 send_to，一个会话发送变慢时
                    // 会卡住所有 UDP 会话的收发。
                    return out.send(payload).await;
                }
            }
        }

        let proxy = core.select_proxy_for(target, None).await?;
        let wrap: WrapResponse = Arc::new(wrap_response);
        let mut recv_task: Option<tokio::task::AbortHandle> = None;
        let upstream = match &proxy {
            Proxy::Direct { .. } | Proxy::Dns { .. } => {
                let ip = resolve_host(&target.host).await?;
                let dest = SocketAddr::new(ip, target.port);
                let upstream = Arc::new(crate::net::bind_udp_for(dest).await?);
                let up = upstream.clone();
                let t = target.clone();
                let handle = tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    loop {
                        // 空闲超时自回收：会话表只在下次 send 时清理，
                        // 任务不能靠它，60 秒没回包就退出释放 socket/缓冲。
                        let (n, _) = match tokio::time::timeout(
                            SESSION_IDLE,
                            up.recv_from(&mut buf),
                        )
                        .await
                        {
                            Ok(Ok(v)) => v,
                            _ => break,
                        };
                        sink(wrap(&buf[..n], &t));
                    }
                });
                recv_task = Some(handle.abort_handle());
                Upstream::Direct { upstream, dest }
            }
            other => match proxy::spawn_proxy_session(
                other.clone(),
                target.clone(),
                sink.clone(),
                wrap.clone(),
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

        let out = {
            let mut map = self.map.lock().await;
            if let Some(old) = map.insert(
                key,
                Session {
                    target: tkey,
                    upstream,
                    last_used: Instant::now(),
                    recv_task,
                },
            ) {
                old.abort_recv();
            }
            match map.get(&key).map(|s| &s.upstream) {
                Some(Upstream::Direct { upstream, dest }) => {
                    SendTo::Direct(upstream.clone(), *dest)
                }
                Some(Upstream::Proxied { tx }) => SendTo::Proxied(tx.clone()),
                None => return Ok(()),
            }
        };
        out.send(payload).await
    }

    /// 清理空闲会话并中止其回包任务。按 `SWEEP_INTERVAL` 节流：
    /// 此前每个 UDP 包都把整张表扫描一遍，会话多时开销随包数增长。
    fn sweep_expired(&self, map: &mut HashMap<SocketAddr, Session>) {
        let mut last = self.last_sweep.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < SWEEP_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
        map.retain(|_, s| {
            let keep = s.last_used.elapsed() < SESSION_IDLE;
            if !keep {
                s.abort_recv();
            }
            keep
        });
    }

    pub async fn clear(&self) {
        let mut map = self.map.lock().await;
        for s in map.values() {
            s.abort_recv();
        }
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::runtime::Handle;

    /// 回归：会话被清理（空闲过期 / clear / 同端口换目标）后，接收任务与 UDP socket
    /// 必须随之退出，否则每个会话留下 1 个任务 + 64KB 缓冲 + 1 个 socket。
    #[tokio::test]
    async fn cleared_session_releases_recv_task() {
        let cfg = crate::config::Config::from_str("mode: direct\n").unwrap();
        let core = Arc::new(Core::new(cfg, None));
        let sessions = UdpSessions::new();
        let before = Handle::current().metrics().num_alive_tasks();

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
            Handle::current().metrics().num_alive_tasks() >= before + 1000,
            "每个会话应启动一个接收任务"
        );

        sessions.clear().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            Handle::current().metrics().num_alive_tasks(),
            before,
            "清理后接收任务应全部退出"
        );
    }
}
