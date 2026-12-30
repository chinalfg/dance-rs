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
            map.retain(|_, s| {
                let keep = s.last_used.elapsed() < SESSION_IDLE;
                if !keep {
                    s.abort_recv();
                }
                keep
            });
            if let Some(s) = map.get_mut(&key) {
                if s.target == tkey {
                    s.last_used = Instant::now();
                    return match &s.upstream {
                        Upstream::Direct { upstream, dest } => {
                            upstream.send_to(payload, *dest).await?;
                            Ok(())
                        }
                        Upstream::Proxied { tx } => {
                            let _ = tx.try_send(payload.to_vec());
                            Ok(())
                        }
                    };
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

        let (direct, proxied) = {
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
                    (Some((upstream.clone(), *dest)), None)
                }
                Some(Upstream::Proxied { tx }) => (None, Some(tx.clone())),
                None => (None, None),
            }
        };
        if let Some((upstream, dest)) = direct {
            upstream.send_to(payload, dest).await?;
        } else if let Some(tx) = proxied {
            let _ = tx.try_send(payload.to_vec());
        }
        Ok(())
    }

    pub async fn clear(&self) {
        let mut map = self.map.lock().await;
        for s in map.values() {
            s.abort_recv();
        }
        map.clear();
    }
}
