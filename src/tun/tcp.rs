//! TUN 上的用户态 TCP/IP 栈（基于 smoltcp）。
//!
//! 数据流：
//!
//! ```text
//! Android VpnService fd
//!     │ IPv4 TCP 包
//!     ▼
//! TunDevice (rx) ──► smoltcp Interface ──► TcpSocket ──► bridge 任务
//!                                                         │
//!                                          Core::connect_target (路由/代理)
//!                                                         │
//!     ◄── TunDevice (tx) ◄── smoltcp Interface ◄── TcpSocket ◄── DuplexStream
//! ```
//!
//! 每个 TCP 连接占一个 smoltcp TcpSocket + 一个 tokio bridge 任务；SocketSet 由
//! 单个 TUN 循环独占，避免跨任务借用与加锁。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, CongestionControl, Socket as TcpSocket, State};
use smoltcp::socket::udp::{PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket, UdpMetadata};
use smoltcp::wire::IpEndpoint;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::core::Core;
use crate::outbound::Target;

// 手机端并发连接远比桌面多（浏览器 + 各 App 同时走 VPN），160 个槽位更贴近实际；
// 单槽缓冲降为 32KB，总内存与原先 64×64KB 持平（约 10MB）。
const MAX_SOCKETS: usize = 160;
const SOCKET_BUFFER: usize = 32 * 1024;
const MTU: usize = 1500;
const CHANNEL_CAP: usize = 16;
/// 下行待发队列上限（2×socket 缓冲）：满了就停从 bridge 取数，
/// 让 channel→duplex→代理读端逐级背压，队列不再无界堆积涨 RSS。
const PENDING_OUT_CAP: usize = 64 * 1024;
/// 待写 TUN 包队列上限：EAGAIN 持续时丢弃多余包，TCP 靠重传恢复。
const PENDING_TX_CAP: usize = 256;
const TCP_KEEP_IDLE: Duration = Duration::from_secs(120);
/// 连接进入关闭流程后的宽限期，超过即强制回收槽位（正常 ACK/FIN 远小于 3 秒）。
const CLOSE_GRACE_MS: i64 = 3_000;
/// 只收到 SYN 未完成握手的最长等待时间。
const HANDSHAKE_TIMEOUT_MS: i64 = 10_000;
/// mixed 栈 UDP socket 池：按目标端口一个 socket（any_ip + local_address 区分目标 IP）。
const MAX_UDP_SOCKETS: usize = 64;
const UDP_BUFFER: usize = 32 * 1024;
const UDP_IDLE_MS: i64 = 60_000;

/// mixed 栈从 smoltcp UDP socket 收到的一个数据报。
#[derive(Debug, Clone)]
pub struct UdpDatagram {
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
    pub data: Vec<u8>,
}

struct UdpSlot {
    handle: SocketHandle,
    last_ms: i64,
}

/// smoltcp 发出的待写入 TUN 的原始 IP 包。
struct TunRxToken {
    buffer: Vec<u8>,
}

struct TunTxToken<'a> {
    tx: &'a mut VecDeque<Vec<u8>>,
}

impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer)
    }
}

impl TxToken for TunTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        self.tx.push_back(buffer);
        result
    }
}

/// 与 tokio 非阻塞 TUN fd 对接的 smoltcp PHY 设备。
struct TunDevice {
    #[allow(dead_code)]
    fd: RawFd,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl Device for TunDevice {
    type RxToken<'a> = TunRxToken;
    type TxToken<'a> = TunTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buffer = self.rx.pop_front()?;
        Some((TunRxToken { buffer }, TunTxToken { tx: &mut self.tx }))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken { tx: &mut self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps.max_burst_size = Some(64);
        // TUN 不做硬件校验卸载，必须让 smoltcp 自己计算 TCP/IP 校验和。
        caps.checksum.ipv4 = Checksum::Both;
        caps.checksum.tcp = Checksum::Both;
        caps.checksum.udp = Checksum::Both;
        caps.checksum.icmpv4 = Checksum::Both;
        caps.checksum.icmpv6 = Checksum::Both;
        caps
    }
}

/// TUN 循环 → bridge 任务。
enum ToBridge {
    Data(Vec<u8>),
    Eof,
}

/// bridge 任务 → TUN 循环。
enum FromBridge {
    Data(Vec<u8>),
    Close,
}

struct Slot {
    /// 当前连接的四元组，用于识别 SYN 重传（避免重复分配 socket）。
    tuple: Option<(IpAddr, u16, IpAddr, u16)>,
    to_bridge: Option<mpsc::Sender<ToBridge>>,
    from_bridge: Option<mpsc::Receiver<FromBridge>>,
    /// 尚未写入 smoltcp TX 缓冲的数据（窗口满时暂存，避免丢包）。
    pending_out: VecDeque<u8>,
    /// 已向 bridge 发送过 EOF。
    eof_sent: bool,
    /// 已向 smoltcp 发出 FIN。
    fin_sent: bool,
    /// 分配时间（毫秒），用于清理僵死的 Listen socket。
    created_ms: i64,
    /// 进入关闭流程的时间（毫秒），用于在宽限期后强制回收槽位。
    closing_ms: i64,
}

impl Slot {
    fn free() -> Self {
        Self {
            tuple: None,
            to_bridge: None,
            from_bridge: None,
            pending_out: VecDeque::new(),
            eof_sent: false,
            fin_sent: false,
            created_ms: 0,
            closing_ms: 0,
        }
    }

    fn reset(&mut self, handle: SocketHandle, sockets: &mut SocketSet<'static>) {
        let sock = sockets.get_mut::<TcpSocket>(handle);
        sock.abort();
        // 重新分配时调用 listen，要求 socket 处于 Closed 状态。
        *self = Self::free();
    }
}

/// 用户态 TCP/IP 栈。
pub struct TcpStack {
    device: TunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    handles: Vec<SocketHandle>,
    slots: Vec<Slot>,
    /// 写回 TUN 时 EAGAIN 暂存的数据包。
    pending_tx: VecDeque<Vec<u8>>,
    /// 上次因槽位耗尽打印告警的时间，避免刷屏。
    last_exhausted_ms: i64,
    /// mixed 栈：UDP 也进 smoltcp Interface 终止（mips/system 时 UDP 直通转发，不建 socket）。
    mixed_udp: bool,
    udp_sockets: HashMap<u16, UdpSlot>,
    udp_inbox: VecDeque<UdpDatagram>,
}

impl TcpStack {
    pub fn new(fd: RawFd) -> Self {
        Self::with_mixed_udp(fd, false)
    }

    pub fn with_mixed_udp(fd: RawFd, mixed_udp: bool) -> Self {
        let mut device = TunDevice {
            fd,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random::<u64>();
        let mut iface = Interface::new(config, &mut device, SmolInstant::from_millis(now_ms()));
        // 关键：Android TUN 上目的 IP 是任意公网地址（或 fake-ip），
        // 不能限定为某个本地接口 IP。
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)),
                32,
            ));
            // 与 Android VpnService 的 IPv6 地址保持一致，支撑双栈 TUN。
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1)),
                126,
            ));
        });

        let mut sockets = SocketSet::new(Vec::with_capacity(MAX_SOCKETS));
        let mut handles = Vec::with_capacity(MAX_SOCKETS);
        let mut slots = Vec::with_capacity(MAX_SOCKETS);
        for _ in 0..MAX_SOCKETS {
            handles.push(sockets.add(TcpSocket::new(
                tcp::SocketBuffer::new(vec![0u8; SOCKET_BUFFER]),
                tcp::SocketBuffer::new(vec![0u8; SOCKET_BUFFER]),
            )));
            slots.push(Slot::free());
        }

        Self {
            device,
            iface,
            sockets,
            handles,
            slots,
            pending_tx: VecDeque::new(),
            last_exhausted_ms: 0,
            mixed_udp,
            udp_sockets: HashMap::new(),
            udp_inbox: VecDeque::new(),
        }
    }

    pub fn mixed_udp(&self) -> bool {
        self.mixed_udp
    }

    /// mixed 栈：确保目标端口有 UDP socket（池满时淘汰最久未用的）。
    fn ensure_udp_socket(&mut self, dport: u16) {
        let now = now_ms();
        if let Some(slot) = self.udp_sockets.get_mut(&dport) {
            slot.last_ms = now;
            return;
        }
        // 先清过期，再按需淘汰最旧。
        let expired: Vec<u16> = self
            .udp_sockets
            .iter()
            .filter(|(_, v)| now - v.last_ms > UDP_IDLE_MS)
            .map(|(k, _)| *k)
            .collect();
        for port in expired {
            if let Some(slot) = self.udp_sockets.remove(&port) {
                self.sockets.remove(slot.handle);
            }
        }
        if self.udp_sockets.len() >= MAX_UDP_SOCKETS {
            if let Some(oldest) = self
                .udp_sockets
                .iter()
                .min_by_key(|(_, v)| v.last_ms)
                .map(|(k, _)| *k)
            {
                if let Some(slot) = self.udp_sockets.remove(&oldest) {
                    self.sockets.remove(slot.handle);
                }
            }
        }
        let mut sock = UdpSocket::new(
            UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 32], vec![0u8; UDP_BUFFER]),
            UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 32], vec![0u8; UDP_BUFFER]),
        );
        if sock
            .bind(IpListenEndpoint {
                addr: None,
                port: dport,
            })
            .is_err()
        {
            tracing::warn!("TUN mixed UDP bind port {dport} failed");
            return;
        }
        let handle = self.sockets.add(sock);
        self.udp_sockets.insert(
            dport,
            UdpSlot {
                handle,
                last_ms: now,
            },
        );
    }

    /// 取走 mixed 栈已收到的 UDP 数据报（poll 后调用）。
    pub fn take_udp_datagrams(&mut self) -> Vec<UdpDatagram> {
        self.udp_inbox.drain(..).collect()
    }

    /// mixed 栈：经 UDP socket 回包，源地址固定为原目标 (dst, dport)。
    /// 返回 false 表示 socket 不存在/缓冲满（UDP 丢弃语义，调用方不重试）。
    pub fn send_udp(&mut self, dst: IpAddr, dport: u16, client: IpAddr, sport: u16, data: &[u8]) -> bool {
        self.ensure_udp_socket(dport);
        let Some(slot) = self.udp_sockets.get(&dport) else {
            return false;
        };
        let handle = slot.handle;
        let meta = UdpMetadata {
            endpoint: IpEndpoint::new(to_smol_ip(client), sport),
            local_address: Some(to_smol_ip(dst)),
            meta: Default::default(),
        };
        let sock = self.sockets.get_mut::<UdpSocket>(handle);
        sock.send_slice(data, meta).is_ok()
    }

    /// 分析一个 IPv4/IPv6 包：TCP 分配 socket 并入队；mixed 栈下 UDP 也入队
    /// 进 smoltcp UDP socket。返回 true 表示已被协议栈消费（调用方应 poll）。
    pub fn feed_packet(&mut self, raw: &[u8]) -> bool {
        let Some((src, sport, dst, dport, syn)) = parse_tcp_packet(raw) else {
            if self.mixed_udp {
                if let Some(ip) = super::parse_ip_packet(raw) {
                    if ip.proto == 17 {
                        if let Some((_, dport, _)) = super::parse_udp(&ip.payload) {
                            self.ensure_udp_socket(dport);
                            if self.device.rx.len() < 512 {
                                self.device.rx.push_back(raw.to_vec());
                            }
                            return true;
                        }
                    }
                }
            }
            return false;
        };
        if syn {
            // SYN 重传：已有相同四元组的连接，不再分配新 socket。
            let tuple = Some((src, sport, dst, dport));
            let exists = self.slots.iter().any(|s| s.tuple == tuple);
            if !exists {
                self.allocate(src, sport, dst, dport);
            }
        }
        if self.device.rx.len() < 512 {
            self.device.rx.push_back(raw.to_vec());
        }
        true
    }

    fn allocate(&mut self, src: IpAddr, sport: u16, dst: IpAddr, dport: u16) {
        let Some(idx) = self.slots.iter().position(|s| s.tuple.is_none()) else {
            let now = now_ms();
            if now - self.last_exhausted_ms > 3_000 {
                self.last_exhausted_ms = now;
                let in_use = self.slots.iter().filter(|s| s.tuple.is_some()).count();
                tracing::warn!("TUN TCP socket pool exhausted ({in_use}/{MAX_SOCKETS} in use)");
            }
            return;
        };
        let handle = self.handles[idx];
        let sock = self.sockets.get_mut::<TcpSocket>(handle);
        sock.abort();
        sock.set_timeout(Some(TCP_KEEP_IDLE.into()));
        sock.set_congestion_control(CongestionControl::Cubic);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        if sock
            .listen(IpListenEndpoint {
                addr: None,
                port: dport,
            })
            .is_err()
        {
            tracing::warn!("TUN TCP listen on port {dport} failed");
            return;
        }
        let slot = &mut self.slots[idx];
        slot.tuple = Some((src, sport, dst, dport));
        slot.created_ms = now_ms();
    }

    /// 驱动 smoltcp 协议栈、收发各连接数据，返回需要写回 TUN 的包。
    pub fn poll(&mut self, core: &Arc<Core>) -> Vec<Vec<u8>> {
        let now = now_ms();
        self.iface
            .poll(SmolInstant::from_millis(now), &mut self.device, &mut self.sockets);
        self.drain_udp_sockets(now);

        for idx in 0..MAX_SOCKETS {
            let handle = self.handles[idx];
            let state = {
                let sock = self.sockets.get::<TcpSocket>(handle);
                (sock.state(), sock.may_send(), sock.can_recv())
            };
            let (state, may_send, can_recv) = state;
            if state == State::Closed {
                if self.slots[idx].tuple.is_some() {
                    self.slots[idx].reset(handle, &mut self.sockets);
                }
                continue;
            }
            // TIME_WAIT 已完成双向 FIN 交换，立即回收槽位给新连接（否则高峰并发易占满）。
            if state == State::TimeWait && self.slots[idx].tuple.is_some() {
                self.slots[idx].reset(handle, &mut self.sockets);
                continue;
            }
            // 僵死的 Listen / SynReceived（只收到 SYN 未完成握手）超过 10 秒回收。
            if matches!(state, State::Listen | State::SynReceived)
                && now - self.slots[idx].created_ms > HANDSHAKE_TIMEOUT_MS
            {
                self.slots[idx].reset(handle, &mut self.sockets);
                continue;
            }
            if self.slots[idx].tuple.is_none() {
                continue;
            }

            // 关闭流程超过宽限期仍未收敛（对端不回 FIN/ACK 等）→ 强制回收，避免占满连接槽。
            if self.slots[idx].closing_ms > 0 && now - self.slots[idx].closing_ms > CLOSE_GRACE_MS {
                self.slots[idx].reset(handle, &mut self.sockets);
                continue;
            }

            // 1) smoltcp 收到的数据 → bridge 任务
            if can_recv {
                let mut buf = [0u8; 8192];
                let to_bridge = self.slots[idx].to_bridge.clone();
                let sock = self.sockets.get_mut::<TcpSocket>(handle);
                if let Some(tx) = to_bridge {
                    while sock.can_recv() {
                        // 先预留通道槽位：队列满时停止读取，让 TCP 接收窗口收紧形成背压，
                        // 绝不能丢弃已从 socket 读出的字节（否则上行数据会静默截断）。
                        let Ok(permit) = tx.try_reserve() else { break };
                        match sock.recv_slice(&mut buf) {
                            Ok(n) if n > 0 => permit.send(ToBridge::Data(buf[..n].to_vec())),
                            _ => break,
                        }
                    }
                }
            }

            // 2) 对端已关闭（FIN）→ 通知 bridge 并回送 FIN
            if matches!(state, State::CloseWait | State::FinWait2 | State::TimeWait)
                && !self.slots[idx].eof_sent
            {
                // 通道满时下轮再试，避免 EOF 标记被丢弃导致上行无法正常收尾。
                let sent = self.slots[idx]
                    .to_bridge
                    .as_ref()
                    .map(|tx| tx.try_send(ToBridge::Eof).is_ok())
                    .unwrap_or(true);
                if sent {
                    self.slots[idx].eof_sent = true;
                }
            }
            if matches!(state, State::CloseWait | State::Closing) && !self.slots[idx].fin_sent {
                self.slots[idx].fin_sent = true;
                if self.slots[idx].closing_ms == 0 {
                    self.slots[idx].closing_ms = now;
                }
                let sock = self.sockets.get_mut::<TcpSocket>(handle);
                let _ = sock.close();
            }

            // 3) bridge 任务数据 → smoltcp TX 缓冲
            if may_send {
                let slot = &mut self.slots[idx];
                if let Some(rx) = &mut slot.from_bridge {
                    while slot.pending_out.len() < PENDING_OUT_CAP {
                        let Ok(cmd) = rx.try_recv() else { break };
                        match cmd {
                            FromBridge::Data(d) => slot.pending_out.extend(d),
                            FromBridge::Close => {
                                if !slot.fin_sent {
                                    slot.fin_sent = true;
                                    if slot.closing_ms == 0 {
                                        slot.closing_ms = now;
                                    }
                                    let sock = self.sockets.get_mut::<TcpSocket>(handle);
                                    let _ = sock.close();
                                }
                            }
                        }
                    }
                }
                let slot = &mut self.slots[idx];
                let sock = self.sockets.get_mut::<TcpSocket>(handle);
                while sock.may_send() && !slot.pending_out.is_empty() {
                    let n = slot.pending_out.len().min(8192);
                    let written = {
                        let buf = slot.pending_out.make_contiguous();
                        sock.send_slice(&buf[..n]).unwrap_or(0)
                    };
                    if written == 0 {
                        break;
                    }
                    slot.pending_out.drain(..written);
                }
                // 队列排空后释放峰值容量，避免 RSS 长期挂在高水位。
                if slot.pending_out.is_empty() && slot.pending_out.capacity() > PENDING_OUT_CAP {
                    slot.pending_out.shrink_to_fit();
                }
            }

            // 3.5) bridge 任务已退出且响应数据全部写入 smoltcp 后，再向客户端发 FIN，
            // 避免丢失代理最后的响应字节（例如上传完成后的 200 应答）。
            if !self.slots[idx].fin_sent && self.slots[idx].pending_out.is_empty() {
                let bridge_done = self.slots[idx]
                    .from_bridge
                    .as_ref()
                    .is_some_and(|rx| rx.is_closed() && rx.is_empty());
                if bridge_done {
                    self.slots[idx].fin_sent = true;
                    if self.slots[idx].closing_ms == 0 {
                        self.slots[idx].closing_ms = now;
                    }
                    let sock = self.sockets.get_mut::<TcpSocket>(handle);
                    let _ = sock.close();
                }
            }

            // 4) 首次进入 Established 时启动 bridge 任务
            if state == State::Established && self.slots[idx].to_bridge.is_none() {
                if let Some((src_ip, _, dst_ip, dst_port)) = self.slots[idx].tuple {
                    let host = core
                        .dns_state
                        .as_ref()
                        .and_then(|s| s.resolve_fake(dst_ip))
                        .unwrap_or_else(|| dst_ip.to_string());
                    let target = Target { host, port: dst_port };
                    let (tb, rb) = mpsc::channel(CHANNEL_CAP);
                    let (bt, br) = mpsc::channel(CHANNEL_CAP);
                    self.slots[idx].to_bridge = Some(tb);
                    self.slots[idx].from_bridge = Some(br);
                    tokio::spawn(bridge(core.clone(), target, src_ip, rb, bt));
                }
            }
        }

        // 本轮从 bridge 写入 socket 的新数据立刻再 poll 一次发出，避免等下一个 tick 才发送。
        self.iface
            .poll(SmolInstant::from_millis(now_ms()), &mut self.device, &mut self.sockets);
        self.pending_tx.extend(self.device.tx.drain(..));
        while self.pending_tx.len() > PENDING_TX_CAP {
            self.pending_tx.pop_front();
        }
        // 返回当前所有待写包，由调用方异步写入 TUN。
        let result: Vec<Vec<u8>> = self.pending_tx.drain(..).collect();
        result
    }

    /// mixed 栈：把 UDP socket 里的数据报搬进 inbox，等 TUN 循环取走转发。
    fn drain_udp_sockets(&mut self, now: i64) {
        if !self.mixed_udp || self.udp_sockets.is_empty() {
            return;
        }
        let ports: Vec<u16> = self.udp_sockets.keys().copied().collect();
        for port in ports {
            let Some(slot) = self.udp_sockets.get_mut(&port) else {
                continue;
            };
            let handle = slot.handle;
            let sock = self.sockets.get_mut::<UdpSocket>(handle);
            let mut got = false;
            while sock.can_recv() {
                let Ok((data, meta)) = sock.recv() else { break };
                let data = data.to_vec();
                let Some(dst) = meta.local_address.map(from_smol_ip) else {
                    continue;
                };
                got = true;
                if self.udp_inbox.len() < 512 {
                    self.udp_inbox.push_back(UdpDatagram {
                        src: from_smol_ip(meta.endpoint.addr),
                        sport: meta.endpoint.port,
                        dst,
                        dport: port,
                        data,
                    });
                }
            }
            if got {
                if let Some(slot) = self.udp_sockets.get_mut(&port) {
                    slot.last_ms = now;
                }
            }
        }
    }

    /// 测试用：只驱动协议栈收发，不处理 TCP bridge（不需要 Core）。
    #[cfg(test)]
    fn poll_for_test(&mut self) -> Vec<Vec<u8>> {
        let now = now_ms();
        self.iface
            .poll(SmolInstant::from_millis(now), &mut self.device, &mut self.sockets);
        self.drain_udp_sockets(now);
        self.device.tx.drain(..).collect()
    }

    /// 写入失败（EAGAIN）时把数据包放回队列，下次 poll 重试。
    pub fn requeue_tx(&mut self, packets: Vec<Vec<u8>>) {
        for p in packets.into_iter().rev() {
            if self.pending_tx.len() >= PENDING_TX_CAP {
                break;
            }
            self.pending_tx.push_front(p);
        }
    }
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from(v4.octets())),
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from(v6.octets())),
    }
}

fn from_smol_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.octets())),
        IpAddress::Ipv6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(v6.octets())),
    }
}

/// 解析 IPv4 / IPv6 TCP 包，返回 `(src, sport, dst, dport, is_syn)`。
fn parse_tcp_packet(raw: &[u8]) -> Option<(IpAddr, u16, IpAddr, u16, bool)> {
    if raw.len() < 40 {
        return None;
    }
    let (src, dst, tcp) = match raw[0] >> 4 {
        4 => {
            if raw[9] != 6 {
                return None;
            }
            let ihl = (raw[0] & 0x0F) as usize * 4;
            if ihl < 20 || raw.len() < ihl + 20 {
                return None;
            }
            let total = u16::from_be_bytes([raw[2], raw[3]]) as usize;
            if total > 0 && raw.len() < total {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15])),
                IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19])),
                &raw[ihl..],
            )
        }
        6 => {
            // IPv6 固定头 40 字节；只处理 next header 直接是 TCP（6）的包。
            if raw[6] != 6 {
                return None;
            }
            let payload_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
            let end = 40 + payload_len;
            if payload_len < 20 || raw.len() < end {
                return None;
            }
            let mut sb = [0u8; 16];
            let mut db = [0u8; 16];
            sb.copy_from_slice(&raw[8..24]);
            db.copy_from_slice(&raw[24..40]);
            (IpAddr::V6(sb.into()), IpAddr::V6(db.into()), &raw[40..end])
        }
        _ => return None,
    };
    let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    let syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
    Some((src, sport, dst, dport, syn))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// 将 smoltcp 的 TCP 字节流桥接到 dance-rs 的出站连接。
async fn bridge(
    core: Arc<Core>,
    target: Target,
    src_ip: IpAddr,
    mut from_stack: mpsc::Receiver<ToBridge>,
    to_stack: mpsc::Sender<FromBridge>,
) {
    // IP 直连时先等首包嗅探域名（缓冲首包，连接后原样转发，不丢字节）。
    let mut meta = crate::core::ConnMeta {
        src_ip: Some(src_ip),
        inbound: Some("TUN".to_string()),
        ..Default::default()
    };
    let mut buffered: Vec<u8> = Vec::new();
    if let Some(proto) = core.sniff_protocol(&target) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
        while meta.sniffed_host.is_none() && buffered.len() < 4096 {
            match tokio::time::timeout_at(deadline, from_stack.recv()).await {
                Ok(Some(ToBridge::Data(d))) => {
                    buffered.extend_from_slice(&d);
                    meta.sniffed_host = crate::sniffer::sniff_domain(proto, &buffered);
                }
                Ok(Some(ToBridge::Eof)) | Ok(None) | Err(_) => break,
            }
        }
    }
    let conn = match core.connect_tracked(&target, &meta).await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("TUN TCP connect {}:{} failed: {e:#}", target.host, target.port);
            let _ = to_stack.send(FromBridge::Close).await;
            return;
        }
    };
    let (client_io, mut bridge_io) = tokio::io::duplex(64 * 1024);
    let to_stack_relay = to_stack.clone();
    let relay = tokio::spawn(async move {
        let _ = conn.relay(client_io).await;
        let _ = to_stack_relay.send(FromBridge::Close).await;
    });

    if !buffered.is_empty() && bridge_io.write_all(&buffered).await.is_err() {
        relay.abort();
        return;
    }
    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            r = bridge_io.read(&mut buf) => {
                match r {
                    Ok(0) => break,
                    Ok(n) => {
                        if to_stack.send(FromBridge::Data(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            cmd = from_stack.recv() => {
                match cmd {
                    Some(ToBridge::Data(d)) => {
                        if bridge_io.write_all(&d).await.is_err() {
                            break;
                        }
                    }
                    Some(ToBridge::Eof) => {
                        let _ = bridge_io.shutdown().await;
                    }
                    None => break,
                }
            }
        }
    }
    relay.abort();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn parse_syn_packet() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32..34].copy_from_slice(&[0x50, 0x02]); // data offset 5, SYN
        let (src, sport, dst, dport, syn) = parse_tcp_packet(&pkt).unwrap();
        assert_eq!(src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(dst, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!((sport, dport), (54321, 443));
        assert!(syn);
    }

    #[test]
    fn parse_ipv6_syn_packet() {
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = 6; // TCP
        pkt[8..24].copy_from_slice(&Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1).octets());
        pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());
        pkt[40..42].copy_from_slice(&54321u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[52..54].copy_from_slice(&[0x50, 0x02]); // data offset 5, SYN
        let (src, sport, dst, dport, syn) = parse_tcp_packet(&pkt).unwrap();
        assert_eq!(src, IpAddr::V6(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1)));
        assert_eq!(dst, IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)));
        assert_eq!((sport, dport), (54321, 443));
        assert!(syn);
    }

    #[test]
    fn parse_ack_not_syn() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[13] = 0x50;
        pkt[33] = 0x10; // ACK
        assert!(!parse_tcp_packet(&pkt).unwrap().4);
    }

    #[test]
    fn mixed_stack_udp_roundtrip() {
        // mixed 栈：UDP 进 smoltcp socket 终止，回包也由 socket 发出。
        let mut stack = TcpStack::with_mixed_udp(-1, true);
        let pkt = crate::tun::build_ipv4_udp(
            Ipv4Addr::new(10, 0, 0, 2),
            53000,
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            b"dns-query",
        );
        assert!(stack.feed_packet(&pkt), "mixed 栈应消费 UDP 包");
        stack.poll_for_test();
        let dgs = stack.take_udp_datagrams();
        assert_eq!(dgs.len(), 1);
        assert_eq!(dgs[0].src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(dgs[0].sport, 53000);
        assert_eq!(dgs[0].dst, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(dgs[0].dport, 53);
        assert_eq!(dgs[0].data, b"dns-query");

        assert!(stack.send_udp(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            53000,
            b"dns-response",
        ));
        let out = stack.poll_for_test();
        assert_eq!(out.len(), 1);
        let ip = crate::tun::parse_ip_packet(&out[0]).unwrap();
        assert_eq!(ip.proto, 17);
        assert_eq!(ip.src, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(ip.dst, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let (sport, dport, data) = crate::tun::parse_udp(&ip.payload).unwrap();
        assert_eq!((sport, dport), (53, 53000));
        assert_eq!(data, b"dns-response");
    }

    #[test]
    fn direct_stack_does_not_consume_udp() {
        // mips/system（直通）：UDP 不进协议栈，feed 返回 false 交直通转发。
        let mut stack = TcpStack::new(-1);
        let pkt = crate::tun::build_ipv4_udp(
            Ipv4Addr::new(10, 0, 0, 2),
            53000,
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            b"dns-query",
        );
        assert!(!stack.feed_packet(&pkt));
        assert!(stack.take_udp_datagrams().is_empty());
    }

    #[test]
    fn new_connection_uses_cubic_congestion_control() {
        // 不需要真实 tun fd：feed_packet 只入队并分配 socket，不触发 poll 写设备。
        let mut stack = TcpStack::new(-1);
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32..34].copy_from_slice(&[0x50, 0x02]); // SYN
        assert!(stack.feed_packet(&pkt));

        let sock = stack.sockets.get::<TcpSocket>(stack.handles[0]);
        assert_eq!(sock.congestion_control(), CongestionControl::Cubic);
    }
}
