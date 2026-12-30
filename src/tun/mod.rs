//! TUN 设备接入：接管 Android VpnService 的 fd，用户态 TCP/IP 栈 + UDP/DNS 转发。
//!
//! TUN 栈（`tun.stack`）：
//! - `mips`（默认）：TCP 进 smoltcp 终止，UDP 直通转发（手工拼回包）。
//! - `mixed`：TCP 进 smoltcp 终止，UDP 也进同一个 smoltcp Interface 用
//!   UDP socket 终止（校验/分发/回包源地址都由协议栈处理），不再直通拼包。
//! - `system`：TCP 不进用户态栈，NAT 改写头部后交给手机内核终止
//!   （见 `system` 模块），UDP 直通转发。

/// TUN 栈种类，由 `tun.stack` 决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunStackKind {
    /// TCP smoltcp + UDP 直通（mips/未知值）。
    Direct,
    /// TCP smoltcp + UDP smoltcp socket（mixed）。
    Mixed,
    /// TCP 内核终止（NAT 改写）+ UDP 直通（system；旧 gvisor 已由 system 替换）。
    System,
}

impl TunStackKind {
    pub fn from_config(stack: Option<&str>) -> Self {
        match stack.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("mixed") => Self::Mixed,
            Some("system") | Some("gvisor") => Self::System, // gvisor 已由 system 替换
            _ => Self::Direct,
        }
    }
}

pub mod system;
pub mod tcp;

/// 从 TUN 配置解析接口地址（去掉 CIDR 前缀），供 system 栈绑定监听。
pub fn tun_addresses(cfg: &crate::config::TunConfig) -> Vec<IpAddr> {
    cfg.inet4_address
        .iter()
        .chain(cfg.inet6_address.iter())
        .filter_map(|a| a.split('/').next().and_then(|h| h.trim().parse().ok()))
        .collect()
}

use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};

use crate::core::Core;
use crate::outbound::Target;

/// 解析后的 IP 包。
#[derive(Debug, Clone)]
pub struct IpPacket {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub payload: Vec<u8>,
}

/// 解析 IPv4 / IPv6 原始包。
pub fn parse_ip_packet(pkt: &[u8]) -> Option<IpPacket> {
    match pkt.first()? >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = (pkt[0] & 0x0F) as usize * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            let end = if total == 0 { pkt.len() } else { total.min(pkt.len()) };
            if end < ihl {
                return None;
            }
            Some(IpPacket {
                src: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                dst: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                proto: pkt[9],
                payload: pkt[ihl..end].to_vec(),
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let mut sb = [0u8; 16];
            let mut db = [0u8; 16];
            sb.copy_from_slice(&pkt[8..24]);
            db.copy_from_slice(&pkt[24..40]);
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let end = 40 + payload_len;
            if end > pkt.len() {
                return None;
            }
            Some(IpPacket {
                src: IpAddr::V6(sb.into()),
                dst: IpAddr::V6(db.into()),
                proto: pkt[6],
                payload: pkt[40..end].to_vec(),
            })
        }
        _ => None,
    }
}

/// 解析 UDP 段，返回 `(源端口, 目标端口, 数据)`。
pub fn parse_udp(seg: &[u8]) -> Option<(u16, u16, &[u8])> {
    if seg.len() < 8 {
        return None;
    }
    let src = u16::from_be_bytes([seg[0], seg[1]]);
    let dst = u16::from_be_bytes([seg[2], seg[3]]);
    let len = u16::from_be_bytes([seg[4], seg[5]]) as usize;
    if len < 8 || len > seg.len() {
        return None;
    }
    Some((src, dst, &seg[8..len]))
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// 构造 IPv4 + UDP 响应包（写回 TUN）。
pub fn build_ipv4_udp(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, data: &[u8]) -> Vec<u8> {
    let udp_len = 8 + data.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv4 头
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let hc = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hc.to_be_bytes());

    // UDP 头
    let off = 20;
    pkt[off..off + 2].copy_from_slice(&sport.to_be_bytes());
    pkt[off + 2..off + 4].copy_from_slice(&dport.to_be_bytes());
    pkt[off + 4..off + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[off + 8..].copy_from_slice(data);
    // UDP checksum（IPv4 可置 0，这里计算以便兼容严格校验）
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[off..]);
    let uc = checksum(&pseudo);
    pkt[off + 6..off + 8].copy_from_slice(&(if uc == 0 { 0xFFFF } else { uc }).to_be_bytes());
    pkt
}

/// 构造 IPv6 + UDP 响应包（写回 TUN）。IPv6 校验和不可为 0，必须计算。
pub fn build_ipv6_udp(
    src: Ipv6Addr,
    sport: u16,
    dst: Ipv6Addr,
    dport: u16,
    data: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + data.len();
    let total_len = 40 + udp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv6 固定头
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17; // UDP
    pkt[7] = 64; // hop limit
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());

    // UDP 头
    let off = 40;
    pkt[off..off + 2].copy_from_slice(&sport.to_be_bytes());
    pkt[off + 2..off + 4].copy_from_slice(&dport.to_be_bytes());
    pkt[off + 4..off + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[off + 8..].copy_from_slice(data);

    // IPv6 伪首部：src(16) + dst(16) + UDP 长度(4) + 保留(3) + next header(1)
    let mut pseudo = Vec::with_capacity(40 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&pkt[off..]);
    let uc = checksum(&pseudo);
    pkt[off + 6..off + 8].copy_from_slice(&(if uc == 0 { 0xFFFF } else { uc }).to_be_bytes());
    pkt
}

/// 单次可读事件内最多读取的包数：批量读取减少协议栈轮询次数，
/// 同时留出机会处理定时轮询与退出信号。
const RX_BATCH: usize = 64;

/// 往 TUN 写入单个包。写缓冲暂时满（EAGAIN）时等待可写后重试，而不是直接丢弃；
/// 等待超过这个时长仍写不出去才放弃这个包。
const TUN_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// UDP 回包通道容量。写任务阻塞时最多缓存这么多包（每包上限约 64KB），
/// 超出即丢弃，避免 TUN 长时间不可写时回包无界堆积。
const UDP_OUT_CAP: usize = 1024;

async fn write_tun_packet(writer: &Arc<AsyncFd<File>>, pkt: &[u8]) {
    let mut rest = pkt;
    while !rest.is_empty() {
        let guard = match tokio::time::timeout(TUN_WRITE_TIMEOUT, writer.writable()).await {
            Ok(Ok(g)) => g,
            _ => return,
        };
        let mut guard = guard;
        let res = guard.try_io(|inner| {
            use std::io::Write;
            inner.get_ref().write(rest)
        });
        match res {
            // try_io 的 Err 表示本次未写出（EAGAIN），等待下一次可写再重试。
            Err(_) => continue,
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Ok(0)) | Ok(Err(_)) => return,
            Ok(Ok(n)) => rest = &rest[n..],
        }
    }
}

/// 接管 Android VpnService 传入的 fd，启动 TUN 读写循环。
pub fn attach(
    fd: RawFd,
    core: Arc<Core>,
    mut shutdown: watch::Receiver<bool>,
    kind: TunStackKind,
    tun_addrs: Vec<IpAddr>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    // dup 一份，避免 Rust 与 Android 双重 close。
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        anyhow::bail!("dup tun fd failed");
    }
    let file = unsafe { File::from_raw_fd(dup_fd) };
    let flags = unsafe { libc::fcntl(dup_fd, libc::F_GETFL) };
    if flags >= 0 {
        unsafe { libc::fcntl(dup_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
    tracing::info!("TUN attached, fd={dup_fd}, stack={kind:?}");

    let handle = tokio::spawn(async move {
        #[allow(deprecated)]
        let async_fd = match AsyncFd::new(file) {
            Ok(a) => a,
            Err(e) => {
                tracing::error!("AsyncFd tun failed: {e}");
                return;
            }
        };
        let writer = Arc::new(async_fd);
        // 所有 UDP 回包经一个通道交给单个写任务，替代原先「每个回包 spawn 一个任务」。
        // 通道有界：TUN 长时间不可写时写任务会卡在等待可写上（单包最多 2s），
        // 此时回包若用无界通道会持续堆积；超过容量直接丢弃，UDP 本身允许丢包。
        let (udp_out_tx, mut udp_out_rx) = mpsc::channel::<Vec<u8>>(UDP_OUT_CAP);
        let udp_out_writer = writer.clone();
        let mut udp_out_shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = udp_out_shutdown.changed() => break,
                    pkt = udp_out_rx.recv() => {
                        let Some(pkt) = pkt else { break };
                        write_tun_packet(&udp_out_writer, &pkt).await;
                    }
                }
            }
        });
        // mixed 栈 UDP 回包通道：worker 把回包 payload 送回 TUN 循环，
        // 由 smoltcp UDP socket 发出（源地址 = 原目标）。
        let (mixed_resp_tx, mut mixed_resp_rx) =
            mpsc::channel::<(IpAddr, u16, IpAddr, u16, Vec<u8>)>(256);
        // UDP/QUIC 与 DNS 处理放到独立 worker，避免慢查询/建连阻塞 TUN 主循环。
        let (udp_tx, udp_rx) = mpsc::channel::<Vec<u8>>(256);
        let udp_rx = Arc::new(tokio::sync::Mutex::new(udp_rx));
        for _ in 0..2 {
            let rx = udp_rx.clone();
            let c = core.clone();
            let out = udp_out_tx.clone();
            tokio::spawn(async move {
                loop {
                    let pkt = {
                        let mut guard = rx.lock().await;
                        guard.recv().await
                    };
                    let Some(raw) = pkt else { break };
                    handle_packet(&raw, &c, &out).await;
                }
            });
        }
        let mut stack = tcp::TcpStack::with_mixed_udp(dup_fd, kind == TunStackKind::Mixed);
        // system 栈：绑 TUN 地址监听，TCP 改写后交内核终止；绑不上回退直通栈。
        let system_stack = if kind == TunStackKind::System {
            let addrs = if tun_addrs.is_empty() {
                vec![
                    IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
                    "fdfe:dcba:9876::1".parse().unwrap(),
                ]
            } else {
                tun_addrs
            };
            match system::SystemStack::start(&addrs, core.clone()) {
                Some(s) => Some(s),
                None => {
                    tracing::warn!("TUN system stack unavailable, falling back to mips");
                    None
                }
            }
        } else {
            None
        };
        let mut tick = tokio::time::interval(Duration::from_millis(5));
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    tracing::info!("TUN shutdown");
                    break;
                }
                // 定时驱动 smoltcp：处理重传、ACK 延迟和各连接数据收发。
                _ = tick.tick() => {
                    let packets = stack.poll(&core);
                    let left = flush_packets(&writer, packets);
                    stack.requeue_tx(left);
                    dispatch_mixed_udp(&mut stack, &core, &mixed_resp_tx);
                }
                // mixed 栈 UDP 回包：进 smoltcp UDP socket 再 poll 发出。
                Some((dst, dport, client, sport, payload)) = mixed_resp_rx.recv() => {
                    stack.send_udp(dst, dport, client, sport, &payload);
                    let packets = stack.poll(&core);
                    let left = flush_packets(&writer, packets);
                    stack.requeue_tx(left);
                    dispatch_mixed_udp(&mut stack, &core, &mixed_resp_tx);
                }
                readable = writer.readable() => {
                    let mut guard = match readable {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    // 一次可读事件内批量读到 EAGAIN，再统一 poll 一次协议栈。
                    // 此前每收到一个 TCP 包就完整 poll 一遍，开销随包数线性增长。
                    let mut fed = false;
                    let mut closed = false;
                    for _ in 0..RX_BATCH {
                        let n = match guard.try_io(|inner| {
                            use std::io::Read;
                            inner.get_ref().read(&mut buf)
                        }) {
                            Ok(Ok(n)) => n,
                            Ok(Err(_)) | Err(_) => break,
                        };
                        if n == 0 {
                            closed = true;
                            break;
                        }
                        let raw = &buf[..n];
                        // system 栈先接管 TCP：改写后写回 TUN 交内核 / 反向还原回包。
                        let mut consumed = false;
                        if let Some(sys) = &system_stack {
                            match sys.process(raw) {
                                system::SystemAction::Write(pkt) => {
                                    let left = flush_packets(&writer, vec![pkt]);
                                    if !left.is_empty() {
                                        // EAGAIN 时丢弃，TCP 靠重传恢复。
                                        tracing::debug!("TUN system stack write EAGAIN, packet dropped");
                                    }
                                    consumed = true;
                                }
                                system::SystemAction::Drop => consumed = true,
                                system::SystemAction::Pass => {}
                            }
                        }
                        if consumed {
                            // 已由 system 栈处理
                        } else if stack.feed_packet(raw) {
                            fed = true;
                        } else if let Some(ip) = parse_ip_packet(raw) {
                            if ip.proto == 17 {
                                // 非阻塞投递给 UDP worker；队列满时丢弃（UDP 无可靠性保证）。
                                let _ = udp_tx.try_send(raw.to_vec());
                            }
                        }
                    }
                    if closed {
                        break;
                    }
                    if fed {
                        // 批内的 TCP（或 mixed 栈 UDP）包统一在这里 poll，发出 SYN-ACK / ACK / 数据报。
                        let packets = stack.poll(&core);
                        let left = flush_packets(&writer, packets);
                        stack.requeue_tx(left);
                        dispatch_mixed_udp(&mut stack, &core, &mixed_resp_tx);
                    }
                }
            }
        }
    });
    Ok(handle)
}

/// 非阻塞写回 TUN，返回因 EAGAIN 未能写出的包（交由 TcpStack 下轮重试）。
fn flush_packets(writer: &Arc<AsyncFd<File>>, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let fd = writer.get_ref().as_raw_fd();
    let mut left = Vec::new();
    for pkt in packets {
        let mut sent = 0;
        while sent < pkt.len() {
            let n = unsafe {
                libc::write(
                    fd,
                    pkt[sent..].as_ptr() as *const libc::c_void,
                    pkt.len() - sent,
                )
            };
            if n > 0 {
                sent += n as usize;
                continue;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                left.push(pkt[sent..].to_vec());
            }
            break;
        }
    }
    left
}

/// mixed 栈：把 smoltcp UDP socket 收到的全部数据报派给 worker 转发，
/// 回包经通道送回 TUN 循环、再由 UDP socket 发出。
fn dispatch_mixed_udp(
    stack: &mut tcp::TcpStack,
    core: &Arc<Core>,
    resp_tx: &mpsc::Sender<(IpAddr, u16, IpAddr, u16, Vec<u8>)>,
) {
    if !stack.mixed_udp() {
        return;
    }
    for dg in stack.take_udp_datagrams() {
        let core = core.clone();
        let resp_tx = resp_tx.clone();
        let (src, sport, dst, dport) = (dg.src, dg.sport, dg.dst, dg.dport);
        let respond: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |payload| {
            let _ = resp_tx.try_send((dst, dport, src, sport, payload));
        });
        tokio::spawn(async move {
            handle_udp_datagram(src, sport, dst, dport, &dg.data, respond, &core).await;
        });
    }
}

async fn handle_packet(
    raw: &[u8],
    core: &Arc<Core>,
    udp_out: &mpsc::Sender<Vec<u8>>,
) {
    let Some(pkt) = parse_ip_packet(raw) else {
        return;
    };
    if pkt.proto != 17 {
        tracing::debug!("TUN skip non-UDP proto={} src={} dst={}", pkt.proto, pkt.src, pkt.dst);
        return;
    }
    let Some((sport, dport, data)) = parse_udp(&pkt.payload) else {
        return;
    };
    let data = data.to_vec();
    // 直通栈回包：手工拼 IP+UDP 包写回 TUN，五元组与请求对称。
    let (src_ip, dest_ip) = (pkt.src, pkt.dst);
    let tx = udp_out.clone();
    let respond: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::new(move |payload| {
        let out = match (src_ip, dest_ip) {
            (IpAddr::V4(client), IpAddr::V4(dest)) => {
                build_ipv4_udp(dest, dport, client, sport, &payload)
            }
            (IpAddr::V6(client), IpAddr::V6(dest)) => {
                build_ipv6_udp(dest, dport, client, sport, &payload)
            }
            _ => return,
        };
        // 容量满说明 TUN 暂时不可写，直接丢弃：闭包是同步的不能阻塞等待，
        // 且 UDP 允许丢包，堆积会重新引入内存问题。
        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(out) {
            tracing::debug!("TUN udp_out queue full, dropping response packet");
        }
    });
    handle_udp_datagram(pkt.src, sport, pkt.dst, dport, &data, respond, core).await;
}

/// UDP 数据报转发（直通栈与 mixed 栈共用）：DNS 劫持、fake-ip 还原、会话发送。
/// `respond` 只收回包 payload，封装方式由调用方决定。
async fn handle_udp_datagram(
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
    data: &[u8],
    respond: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    core: &Arc<Core>,
) {
    if !matches!(
        (src, dst),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    ) {
        return;
    }
    // DNS 劫持：TUN 内任何发往 :53 的请求都交给内置 DNS（fake-ip / 上游转发），
    // 否则 172.19.0.2 / fdfe:dcba:9876::2 这类虚拟 DNS 地址会被当成普通目标直连而失败。
    if dport == 53 {
        if let Some(state) = core.dns_state.as_ref() {
            if let Some(resp) = state.handle(data).await {
                respond(resp);
                return;
            }
        }
    }

    // fake-ip 还原：若目标 IP 是 fake-ip，则查表得到原始域名。
    let host = core
        .dns_state
        .as_ref()
        .and_then(|s| s.resolve_fake(dst))
        .unwrap_or_else(|| dst.to_string());
    let target = Target { host, port: dport };

    let sink: crate::udp::UdpSink = {
        let respond = respond.clone();
        Arc::new(move |raw| respond(raw))
    };
    let wrap = move |resp: &[u8], _t: &Target| resp.to_vec();
    let key = SocketAddr::new(src, sport);
    let _ = core
        .udp_sessions
        .send(core, key, sink, &target, data, wrap)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_kind_from_config() {
        assert_eq!(TunStackKind::from_config(Some("mixed")), TunStackKind::Mixed);
        assert_eq!(TunStackKind::from_config(Some(" Mixed ")), TunStackKind::Mixed);
        assert_eq!(TunStackKind::from_config(Some("mips")), TunStackKind::Direct);
        assert_eq!(TunStackKind::from_config(Some("gvisor")), TunStackKind::System);
        assert_eq!(TunStackKind::from_config(Some("system")), TunStackKind::System);
        assert_eq!(TunStackKind::from_config(Some(" System ")), TunStackKind::System);
        assert_eq!(TunStackKind::from_config(None), TunStackKind::Direct);
    }

    #[test]
    fn ipv4_udp_roundtrip() {
        let pkt = build_ipv4_udp(
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            Ipv4Addr::new(198, 18, 0, 1),
            53000,
            b"dns-response",
        );
        let ip = parse_ip_packet(&pkt).unwrap();
        assert_eq!(ip.proto, 17);
        assert_eq!(ip.src, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(ip.dst, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)));
        let (sport, dport, data) = parse_udp(&ip.payload).unwrap();
        assert_eq!((sport, dport), (53, 53000));
        assert_eq!(data, b"dns-response");
    }

    #[test]
    fn ipv6_udp_roundtrip() {
        let src = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let dst = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
        let pkt = build_ipv6_udp(src, 53, dst, 53000, b"v6-dns-response");
        let ip = parse_ip_packet(&pkt).unwrap();
        assert_eq!(ip.proto, 17);
        assert_eq!(ip.src, IpAddr::V6(src));
        assert_eq!(ip.dst, IpAddr::V6(dst));
        let (sport, dport, data) = parse_udp(&ip.payload).unwrap();
        assert_eq!((sport, dport), (53, 53000));
        assert_eq!(data, b"v6-dns-response");
        // 校验和不能为 0
        assert_ne!(&pkt[46..48], &[0, 0]);
    }
}
