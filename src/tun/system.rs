//! TUN `system` 栈：TCP 不进用户态协议栈，交给手机内核终止。
//!
//! 路子与 sing-tun 的 system stack 相同（NAT 改写，不是 TCP 实现）：
//! - 在 TUN 地址（如 172.19.0.1）上开一个真实的内核 TCP 监听 socket；
//! - App 发往任意目标的 TCP 包从 TUN fd 读出后改写头部：
//!   源 IP 改成 TUN 网段的下一个地址（172.19.0.2）、源端口改成合成端口
//!   （NAT 表里记着原始五元组）、目标改成监听地址，写回 TUN fd，
//!   内核把包投递给本地监听 socket，整个 TCP 状态机（握手/重传/拥塞）
//!   都由内核跑；
//! - `accept()` 拿到真实 TcpStream，按合成端口查回原始目标，
//!   交给 Core 按规则转发；
//! - 内核发出的回包目标是 172.19.0.2（网段内非本地地址），路由进 TUN fd，
//!   读出后反向改写回原始目标地址再写回，App 看到的对端不变。
//!
//! UDP 不走这条路，仍是直通转发（与 mips 相同）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::TcpListener;

use crate::core::Core;
use crate::outbound::Target;

/// 合成端口起始值（与 sing-tun 一致，避开常用端口段）。
const SYNTHETIC_PORT_START: u16 = 10000;
/// NAT 会话闲置回收时间（覆盖 TIME_WAIT 与长连接保活间隔）。
const SESSION_IDLE: Duration = Duration::from_secs(300);
/// NAT 表上限，超过先清闲置会话，仍满则拒绝新连接（丢 SYN，App 会重试）。
const MAX_SESSIONS: usize = 4096;

#[derive(Clone, Copy)]
struct Family {
    /// TUN 接口地址，监听 socket 绑在这里。
    tun_ip: IpAddr,
    /// TUN 网段的下一个地址，改写后的源 IP / 回包目标 IP。
    next_ip: IpAddr,
    listener_port: u16,
}

#[derive(Clone, Copy)]
struct Session {
    source: SocketAddr,
    destination: SocketAddr,
    last_active: Instant,
}

#[derive(Default)]
struct Nat {
    /// (源, 目标) -> 合成端口
    by_tuple: HashMap<(SocketAddr, SocketAddr), u16>,
    /// (是否 IPv6, 合成端口) -> 会话
    by_port: HashMap<(bool, u16), Session>,
    next_port: u16,
}

impl Nat {
    fn lookup_or_alloc(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        listener_port: u16,
    ) -> Option<u16> {
        if let Some(port) = self.by_tuple.get(&(source, destination)) {
            let port = *port;
            if let Some(s) = self.by_port.get_mut(&(source.is_ipv6(), port)) {
                s.last_active = Instant::now();
            }
            return Some(port);
        }
        if self.by_port.len() >= MAX_SESSIONS {
            self.evict_idle();
            if self.by_port.len() >= MAX_SESSIONS {
                return None;
            }
        }
        let v6 = source.is_ipv6();
        for _ in 0..(u16::MAX - SYNTHETIC_PORT_START) {
            let port = self.next_port;
            self.next_port = if port == u16::MAX {
                SYNTHETIC_PORT_START
            } else {
                port + 1
            };
            if port < SYNTHETIC_PORT_START || port == listener_port {
                continue;
            }
            if self.by_port.contains_key(&(v6, port)) {
                continue;
            }
            self.by_tuple.insert((source, destination), port);
            self.by_port.insert(
                (v6, port),
                Session {
                    source,
                    destination,
                    last_active: Instant::now(),
                },
            );
            return Some(port);
        }
        None
    }

    fn lookup_back(&mut self, v6: bool, port: u16) -> Option<Session> {
        let session = self.by_port.get_mut(&(v6, port))?;
        session.last_active = Instant::now();
        Some(*session)
    }

    fn evict_idle(&mut self) {
        let now = Instant::now();
        self.by_port
            .retain(|_, s| now.duration_since(s.last_active) < SESSION_IDLE);
        let alive: std::collections::HashSet<(SocketAddr, SocketAddr)> =
            self.by_port.values().map(|s| (s.source, s.destination)).collect();
        self.by_tuple.retain(|k, _| alive.contains(k));
    }
}

/// 处理结果：放行给原有路径（UDP / 无对应族）、改写后写回 TUN、丢弃。
pub enum SystemAction {
    Pass,
    Write(Vec<u8>),
    Drop,
}

pub struct SystemStack {
    nat: Arc<Mutex<Nat>>,
    v4: Option<Family>,
    v6: Option<Family>,
}

impl SystemStack {
    /// 按 TUN 地址绑监听并启动 accept 循环。IPv4 绑不上返回 None，
    /// 调用方回退 smoltcp 直通栈，不黑洞 TCP。
    pub fn start(addrs: &[IpAddr], core: Arc<Core>) -> Option<Self> {
        let nat = Arc::new(Mutex::new(Nat {
            next_port: SYNTHETIC_PORT_START,
            ..Default::default()
        }));
        let mut v4 = None;
        let mut v6 = None;
        for addr in addrs {
            let Some(next_ip) = next_addr(*addr) else {
                continue;
            };
            let listener = match std::net::TcpListener::bind((*addr, 0)) {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!("TUN system stack bind {addr} failed: {e}");
                    continue;
                }
            };
            let listener_port = listener.local_addr().ok()?.port();
            if listener.set_nonblocking(true).is_err() {
                continue;
            }
            let listener = match TcpListener::from_std(listener) {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!("TUN system stack listener {addr} failed: {e}");
                    continue;
                }
            };
            tracing::info!(
                "TUN system stack listening on {addr}:{listener_port} (next {next_ip})"
            );
            spawn_accept_loop(listener, nat.clone(), core.clone(), addr.is_ipv6());
            let family = Family {
                tun_ip: *addr,
                next_ip,
                listener_port,
            };
            if addr.is_ipv6() {
                v6 = Some(family);
            } else {
                v4 = Some(family);
            }
        }
        if v4.is_none() && v6.is_none() {
            return None;
        }
        Some(Self { nat, v4, v6 })
    }

    /// 处理一个从 TUN fd 读到的包。只接管 TCP，其余放行。
    pub fn process(&self, raw: &[u8]) -> SystemAction {
        let Some(pkt) = parse_tcp(raw) else {
            return SystemAction::Pass;
        };
        let family = if pkt.src.is_ipv6() { self.v6 } else { self.v4 };
        let Some(family) = family else {
            return SystemAction::Pass;
        };

        // 回包：内核监听 socket 发出，目标是 next_ip:合成端口。
        if pkt.src == family.tun_ip
            && pkt.sport == family.listener_port
            && pkt.dst == family.next_ip
        {
            let session = self
                .nat
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .lookup_back(pkt.src.is_ipv6(), pkt.dport);
            let Some(session) = session else {
                return SystemAction::Drop;
            };
            let mut out = raw.to_vec();
            rewrite(
                &mut out,
                &pkt,
                session.destination.ip(),
                session.destination.port(),
                session.source.ip(),
                session.source.port(),
            );
            return SystemAction::Write(out);
        }

        // 已改写包的回环（目标已是监听地址）：不应再出现，丢弃防环。
        if pkt.dst == family.tun_ip && pkt.dport == family.listener_port {
            return SystemAction::Drop;
        }
        // 发往 TUN 网段自身的包不接管（DNS 虚拟地址走 UDP，不在此列）。
        if pkt.dst == family.tun_ip || pkt.dst == family.next_ip {
            return SystemAction::Pass;
        }

        let source = SocketAddr::new(pkt.src, pkt.sport);
        let destination = SocketAddr::new(pkt.dst, pkt.dport);
        let synthetic = self
            .nat
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup_or_alloc(source, destination, family.listener_port);
        let Some(synthetic) = synthetic else {
            return SystemAction::Drop;
        };
        let mut out = raw.to_vec();
        rewrite(
            &mut out,
            &pkt,
            family.next_ip,
            synthetic,
            family.tun_ip,
            family.listener_port,
        );
        SystemAction::Write(out)
    }
}

fn spawn_accept_loop(
    listener: TcpListener,
    nat: Arc<Mutex<Nat>>,
    core: Arc<Core>,
    v6: bool,
) {
    tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("TUN system stack accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let session = nat
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .lookup_back(v6, peer.port());
            let Some(session) = session else {
                // 查不到原始目标的连接（NAT 已回收）直接断开。
                drop(stream);
                continue;
            };
            let dst = session.destination;
            let host = core
                .dns_state
                .as_ref()
                .and_then(|s| s.resolve_fake(dst.ip()))
                .unwrap_or_else(|| dst.ip().to_string());
            let target = Target {
                host,
                port: dst.port(),
            };
            let core = core.clone();
            let in_port = stream.local_addr().map(|a| a.port()).unwrap_or(0);
            tokio::spawn(async move {
                let _ = core
                    .handle_inbound_src(target, stream, "TUN", in_port, Some(session.source.ip()))
                    .await;
            });
        }
    });
}

/// TUN 地址的下一个地址（172.19.0.1 -> 172.19.0.2，fdfe:..::1 -> ::2）。
fn next_addr(addr: IpAddr) -> Option<IpAddr> {
    match addr {
        IpAddr::V4(v4) => {
            let n = u32::from(v4).checked_add(1)?;
            Some(IpAddr::V4(Ipv4Addr::from(n)))
        }
        IpAddr::V6(v6) => {
            let n = u128::from(v6).checked_add(1)?;
            Some(IpAddr::V6(Ipv6Addr::from(n)))
        }
    }
}

struct TcpPacket {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    /// IP 头长度（TCP 头偏移）。
    ihl: usize,
    /// 包有效长度（按 IP 总长截断）。
    end: usize,
}

fn parse_tcp(raw: &[u8]) -> Option<TcpPacket> {
    match raw.first()? >> 4 {
        4 => {
            if raw.len() < 20 || raw[9] != 6 {
                return None;
            }
            let ihl = (raw[0] & 0x0F) as usize * 4;
            if ihl < 20 || raw.len() < ihl + 20 {
                return None;
            }
            // 分片包不改写（首片无完整 TCP 头时 parse 自然失败；非首片 MF/offset 丢给原路径）。
            let frag = u16::from_be_bytes([raw[6], raw[7]]);
            if frag & 0x3FFF != 0 {
                return None;
            }
            let total = u16::from_be_bytes([raw[2], raw[3]]) as usize;
            let end = if total == 0 { raw.len() } else { total.min(raw.len()) };
            if end < ihl + 20 {
                return None;
            }
            Some(TcpPacket {
                src: IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15])),
                dst: IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19])),
                sport: u16::from_be_bytes([raw[ihl], raw[ihl + 1]]),
                dport: u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]),
                ihl,
                end,
            })
        }
        6 => {
            if raw.len() < 60 || raw[6] != 6 {
                return None;
            }
            let payload_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
            let end = 40 + payload_len;
            if end > raw.len() || end < 60 {
                return None;
            }
            let mut sb = [0u8; 16];
            let mut db = [0u8; 16];
            sb.copy_from_slice(&raw[8..24]);
            db.copy_from_slice(&raw[24..40]);
            Some(TcpPacket {
                src: IpAddr::V6(sb.into()),
                dst: IpAddr::V6(db.into()),
                sport: u16::from_be_bytes([raw[40], raw[41]]),
                dport: u16::from_be_bytes([raw[42], raw[43]]),
                ihl: 40,
                end,
            })
        }
        _ => None,
    }
}

/// 改写源/目标地址与端口并重算 IP（IPv4）与 TCP 校验和。
fn rewrite(
    pkt: &mut [u8],
    parsed: &TcpPacket,
    new_src: IpAddr,
    new_sport: u16,
    new_dst: IpAddr,
    new_dport: u16,
) {
    let ihl = parsed.ihl;
    match (new_src, new_dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
            pkt[10] = 0;
            pkt[11] = 0;
            let hc = super::checksum(&pkt[..ihl]);
            pkt[10..12].copy_from_slice(&hc.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pkt[8..24].copy_from_slice(&s.octets());
            pkt[24..40].copy_from_slice(&d.octets());
        }
        _ => return,
    }
    pkt[ihl..ihl + 2].copy_from_slice(&new_sport.to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&new_dport.to_be_bytes());
    pkt[ihl + 16] = 0;
    pkt[ihl + 17] = 0;
    let tcp_len = parsed.end - ihl;
    let mut pseudo = Vec::with_capacity(40 + tcp_len);
    match (new_src, new_dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.push(0);
            pseudo.push(6);
            pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
        }
        _ => return,
    }
    pseudo.extend_from_slice(&pkt[ihl..parsed.end]);
    let tc = super::checksum(&pseudo);
    pkt[ihl + 16..ihl + 18].copy_from_slice(&tc.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_tcp(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, flags: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let hc = super::super::checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&hc.to_be_bytes());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50; // TCP 头长 20
        pkt[33] = flags;
        pkt
    }

    fn stack_no_listener() -> SystemStack {
        // 不绑真实监听：直接构造 Family，测改写逻辑。
        SystemStack {
            nat: Arc::new(Mutex::new(Nat {
                next_port: SYNTHETIC_PORT_START,
                ..Default::default()
            })),
            v4: Some(Family {
                tun_ip: "172.19.0.1".parse().unwrap(),
                next_ip: "172.19.0.2".parse().unwrap(),
                listener_port: 45678,
            }),
            v6: None,
        }
    }

    #[test]
    fn forward_rewrite_and_reply_restore() {
        let stack = stack_no_listener();
        // App SYN: 172.19.0.1:40000 -> 93.184.216.34:443
        let syn = v4_tcp([172, 19, 0, 1], 40000, [93, 184, 216, 34], 443, 0x02);
        let SystemAction::Write(out) = stack.process(&syn) else {
            panic!("forward should rewrite");
        };
        let p = parse_tcp(&out).unwrap();
        assert_eq!(p.src, "172.19.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(p.dst, "172.19.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.dport, 45678);
        assert!(p.sport >= SYNTHETIC_PORT_START);
        // TCP 校验和自洽：含校验和字段整段求和应为 0。
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&[172, 19, 0, 2]);
        pseudo.extend_from_slice(&[172, 19, 0, 1]);
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&out[20..40]);
        assert_eq!(super::super::checksum(&pseudo), 0);

        // 同五元组重传 SYN 复用同一合成端口。
        let SystemAction::Write(out2) = stack.process(&syn) else {
            panic!("retransmit should rewrite");
        };
        assert_eq!(parse_tcp(&out2).unwrap().sport, p.sport);

        // 内核回包: 172.19.0.1:45678 -> 172.19.0.2:合成端口，还原成原始对端。
        let reply = v4_tcp([172, 19, 0, 1], 45678, [172, 19, 0, 2], p.sport, 0x12);
        let SystemAction::Write(back) = stack.process(&reply) else {
            panic!("reply should restore");
        };
        let b = parse_tcp(&back).unwrap();
        assert_eq!(b.src, "93.184.216.34".parse::<IpAddr>().unwrap());
        assert_eq!(b.sport, 443);
        assert_eq!(b.dst, "172.19.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(b.dport, 40000);
    }

    #[test]
    fn udp_and_unknown_reply_pass_or_drop() {
        let stack = stack_no_listener();
        // UDP 包放行给直通转发。
        let mut udp = v4_tcp([172, 19, 0, 1], 40000, [8, 8, 8, 8], 53, 0);
        udp[9] = 17;
        assert!(matches!(stack.process(&udp), SystemAction::Pass));
        // 查不到会话的回包丢弃。
        let reply = v4_tcp([172, 19, 0, 1], 45678, [172, 19, 0, 2], 10001, 0x12);
        assert!(matches!(stack.process(&reply), SystemAction::Drop));
    }

    #[test]
    fn next_addr_v4_v6() {
        assert_eq!(
            next_addr("172.19.0.1".parse().unwrap()),
            Some("172.19.0.2".parse().unwrap())
        );
        assert_eq!(
            next_addr("fdfe:dcba:9876::1".parse().unwrap()),
            Some("fdfe:dcba:9876::2".parse().unwrap())
        );
    }
}
