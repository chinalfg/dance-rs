//! TProxy 透明代理入站：iptables TPROXY / REDIRECT 或 eBPF 重定向送入的流量，
//! 原始目标从 SO_ORIGINAL_DST、本地地址（IP_TRANSPARENT）或 eBPF map 查回，
//! 再按路由规则走出站。IP_TRANSPARENT 需要 root/CAP_NET_ADMIN，
//! 无权限时降级为普通监听（REDIRECT 模式仍可用），并明确告警。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::sync::Arc;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::core::Core;
use crate::outbound::Target;

const IP_TRANSPARENT: libc::c_int = 19;
const IPV6_TRANSPARENT: libc::c_int = 75;
const IP_RECVORIGDSTADDR: libc::c_int = 20;
const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
const IP_PKTINFO: libc::c_int = 8;
const IPV6_PKTINFO: libc::c_int = 50;
const SO_ORIGINAL_DST: libc::c_int = 80;
const SO_COOKIE: libc::c_int = 57;

fn setsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int, val: libc::c_int) -> io::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// 绑定 TProxy TCP 监听（v4 + 可选 v6 双开），返回监听器列表。
fn bind_tcp(port: u16, ipv6: bool) -> Vec<TcpListener> {
    let mut out = Vec::new();
    let mut bind_one = |domain: Domain, addr: SocketAddr, transparent_opt: libc::c_int, level: libc::c_int| {
        let sock = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("tproxy tcp socket failed: {e}");
                return;
            }
        };
        let _ = sock.set_reuse_address(true);
        if domain == Domain::IPV6 {
            let _ = sock.set_only_v6(true);
        }
        if let Err(e) = setsockopt_int(sock.as_raw_fd(), level, transparent_opt, 1) {
            tracing::warn!(
                "tproxy IP_TRANSPARENT failed: {e}（需要 root/CAP_NET_ADMIN；REDIRECT/eBPF 模式仍可用）"
            );
        }
        if let Err(e) = sock.bind(&addr.into()) {
            tracing::warn!("tproxy tcp bind {addr} failed: {e}");
            return;
        }
        if let Err(e) = sock.listen(1024) {
            tracing::warn!("tproxy tcp listen {addr} failed: {e}");
            return;
        }
        let _ = sock.set_nonblocking(true);
        match TcpListener::from_std(sock.into()) {
            Ok(l) => out.push(l),
            Err(e) => tracing::warn!("tproxy tcp listener convert failed: {e}"),
        }
    };
    bind_one(
        Domain::IPV4,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        IP_TRANSPARENT,
        libc::IPPROTO_IP,
    );
    if ipv6 {
        bind_one(
            Domain::IPV6,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            IPV6_TRANSPARENT,
            libc::IPPROTO_IPV6,
        );
    }
    out
}

/// TCP 原始目标：eBPF cookie map 优先，其次 SO_ORIGINAL_DST（REDIRECT），
/// 最后本地地址（IP_TRANSPARENT 时即原始目标）。
fn tcp_orig_dst(stream: &TcpStream, tproxy_port: u16) -> Option<SocketAddr> {
    let fd = stream.as_raw_fd();
    // eBPF 重定向：本地地址是 127.0.0.1:tproxy，原始目标在 map 里
    let mut cookie: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_COOKIE,
            &mut cookie as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret == 0 && cookie != 0 {
        if let Some(orig) = crate::ebpf::orig_by_cookie(cookie) {
            return Some(orig);
        }
    }
    // REDIRECT：SO_ORIGINAL_DST
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut slen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_IP,
            SO_ORIGINAL_DST,
            &mut storage as *mut _ as *mut libc::c_void,
            &mut slen,
        )
    };
    if ret == 0 {
        if let Some(addr) = sockaddr_to_socket(&storage) {
            if addr.port() != tproxy_port || !addr.ip().is_loopback() {
                return Some(addr);
            }
        }
    }
    // IP_TRANSPARENT：本地地址即原始目标
    stream.local_addr().ok()
}

fn sockaddr_to_socket(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))),
                u16::from_be(sin.sin_port),
            ))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)),
                u16::from_be(sin6.sin6_port),
            ))
        }
        _ => None,
    }
}

fn socket_to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(a) => {
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            (storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(a) => {
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_addr.s6_addr = a.ip().octets();
            (storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

/// 启动 TProxy 入站（TCP + UDP），shutdown 时退出。
pub async fn serve(port: u16, ipv6: bool, core: Arc<Core>, shutdown: watch::Receiver<bool>) {
    let listeners = bind_tcp(port, ipv6);
    if listeners.is_empty() {
        tracing::error!("tproxy: no tcp listener bound on :{port}");
    } else {
        tracing::info!("tproxy listening on :{port} (tcp+udp, ipv6={ipv6})");
    }
    for listener in listeners {
        let core = core.clone();
        let mut rx = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => return,
                    accepted = listener.accept() => {
                        let (stream, _peer) = match accepted {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::debug!("tproxy accept error: {e}");
                                continue;
                            }
                        };
                        let core = core.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_tcp(stream, port, core).await {
                                tracing::debug!("tproxy tcp closed: {e:#}");
                            }
                        });
                    }
                }
            }
        });
    }
    // UDP
    for v6 in [false, true] {
        if v6 && !ipv6 {
            continue;
        }
        match bind_udp(port, v6) {
            Ok(sock) => {
                let core = core.clone();
                let mut rx = shutdown.clone();
                tokio::spawn(async move {
                    udp_loop(sock, port, core, &mut rx).await;
                });
            }
            Err(e) => tracing::warn!("tproxy udp bind :{port} v6={v6} failed: {e}"),
        }
    }
    let mut rx = shutdown;
    let _ = rx.changed().await;
}

async fn handle_tcp(stream: TcpStream, tproxy_port: u16, core: Arc<Core>) -> anyhow::Result<()> {
    let orig = tcp_orig_dst(&stream, tproxy_port)
        .ok_or_else(|| anyhow::anyhow!("tproxy: cannot determine original destination"))?;
    // 回环保护：原始目标就是 tproxy 本身说明流量没被正确重定向
    if orig.port() == tproxy_port && orig.ip().is_loopback() {
        anyhow::bail!("tproxy: original destination is tproxy itself ({orig}), dropping");
    }
    let host = core
        .dns_state
        .as_ref()
        .and_then(|s| s.resolve_fake(orig.ip()))
        .unwrap_or_else(|| orig.ip().to_string());
    let target = Target {
        host,
        port: orig.port(),
    };
    core.handle_inbound(target, stream, "TProxy", tproxy_port)
        .await
}

fn bind_udp(port: u16, v6: bool) -> io::Result<Arc<AsyncFd<std::os::fd::OwnedFd>>> {
    let (domain, addr, level, transparent_opt, origdst_opt) = if v6 {
        (
            Domain::IPV6,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            libc::IPPROTO_IPV6,
            IPV6_TRANSPARENT,
            IPV6_RECVORIGDSTADDR,
        )
    } else {
        (
            Domain::IPV4,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            libc::IPPROTO_IP,
            IP_TRANSPARENT,
            IP_RECVORIGDSTADDR,
        )
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    if v6 {
        let _ = sock.set_only_v6(true);
    }
    if let Err(e) = setsockopt_int(sock.as_raw_fd(), level, transparent_opt, 1) {
        tracing::warn!("tproxy udp IP_TRANSPARENT failed: {e}（需要 root/CAP_NET_ADMIN）");
    }
    if let Err(e) = setsockopt_int(sock.as_raw_fd(), level, origdst_opt, 1) {
        tracing::warn!("tproxy udp RECVORIGDSTADDR failed: {e}");
    }
    // 回包伪装源地址需要 IP_PKTINFO
    let pktinfo_opt = if v6 { IPV6_PKTINFO } else { IP_PKTINFO };
    let _ = setsockopt_int(sock.as_raw_fd(), level, pktinfo_opt, 1);
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    let fd: std::os::fd::OwnedFd = sock.into();
    Ok(Arc::new(AsyncFd::new(fd)?))
}

/// recvmsg 收一个数据报，返回 (数据, 源地址, 原始目标 cmsg)。
fn recv_datagram(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr, Option<SocketAddr>)>> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut control = [0u8; 256];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut storage as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len();
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(e);
    }
    let src = sockaddr_to_socket(&storage)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad src addr"))?;
    // 解析 cmsg 找原始目标
    let mut orig = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            if (level == libc::IPPROTO_IP && ty == IP_RECVORIGDSTADDR)
                || (level == libc::IPPROTO_IPV6 && ty == IPV6_RECVORIGDSTADDR)
            {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_storage;
                orig = sockaddr_to_socket(&*data);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok(Some((n as usize, src, orig)))
}

/// sendmsg 发回包，源地址伪装为原始目标（IP_PKTINFO 指定源 IP）。
fn send_datagram(fd: RawFd, data: &[u8], dst: SocketAddr, spoof_src: SocketAddr) {
    let (storage, slen) = socket_to_sockaddr(dst);
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // control: in_pktinfo / in6_pktinfo
    let mut control = [0u8; 128];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &storage as *const _ as *mut libc::c_void;
    msg.msg_namelen = slen;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.len();
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        match spoof_src {
            SocketAddr::V4(a) => {
                (*cmsg).cmsg_level = libc::IPPROTO_IP;
                (*cmsg).cmsg_type = IP_PKTINFO;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
                let pktinfo = libc::CMSG_DATA(cmsg) as *mut libc::in_pktinfo;
                (*pktinfo).ipi_ifindex = 0;
                (*pktinfo).ipi_spec_dst.s_addr = u32::from_ne_bytes(a.ip().octets());
                (*pktinfo).ipi_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
                msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
            }
            SocketAddr::V6(a) => {
                (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                (*cmsg).cmsg_type = IPV6_PKTINFO;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
                let pktinfo = libc::CMSG_DATA(cmsg) as *mut libc::in6_pktinfo;
                (*pktinfo).ipi6_addr.s6_addr = a.ip().octets();
                (*pktinfo).ipi6_ifindex = 0;
                msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
            }
        }
        libc::sendmsg(fd, &msg, 0);
    }
}

async fn udp_loop(
    sock: Arc<AsyncFd<std::os::fd::OwnedFd>>,
    tproxy_port: u16,
    core: Arc<Core>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let fd = sock.get_ref().as_raw_fd();
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            readable = sock.readable() => {
                let mut guard = match readable {
                    Ok(g) => g,
                    Err(_) => return,
                };
                loop {
                    match guard.try_io(|_| recv_datagram(fd, &mut buf)) {
                        Ok(Ok(Some((n, src, orig_cmsg)))) => {
                            let data = buf[..n].to_vec();
                            handle_udp(&sock, tproxy_port, &core, src, orig_cmsg, data).await;
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            tracing::debug!("tproxy udp recv error: {e}");
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }
}

async fn handle_udp(
    sock: &Arc<AsyncFd<std::os::fd::OwnedFd>>,
    tproxy_port: u16,
    core: &Arc<Core>,
    src: SocketAddr,
    orig_cmsg: Option<SocketAddr>,
    data: Vec<u8>,
) {
    // 原始目标：eBPF 源映射优先（重定向时 cmsg 是 127.0.0.1:tproxy），其次 cmsg
    let orig = crate::ebpf::orig_by_src(src).or(orig_cmsg);
    let Some(orig) = orig else {
        tracing::debug!("tproxy udp: no original destination for {src}, dropping");
        return;
    };
    if orig.port() == tproxy_port && orig.ip().is_loopback() {
        tracing::debug!("tproxy udp: original destination is tproxy itself, dropping");
        return;
    }
    let fd = sock.get_ref().as_raw_fd();
    // DNS 劫持：发往 :53 交内置 DNS，回包源伪装为原始目标
    if orig.port() == 53 {
        if let Some(state) = core.dns_state.as_ref() {
            if let Some(resp) = state.handle(&data).await {
                send_datagram(fd, &resp, src, orig);
                return;
            }
        }
    }
    let host = core
        .dns_state
        .as_ref()
        .and_then(|s| s.resolve_fake(orig.ip()))
        .unwrap_or_else(|| orig.ip().to_string());
    let target = Target {
        host,
        port: orig.port(),
    };
    let sink: crate::udp::UdpSink = Arc::new(move |raw| {
        send_datagram(fd, &raw, src, orig);
    });
    let _ = core
        .udp_sessions
        .send(core, src, sink, &target, &data, |resp, _t| resp.to_vec())
        .await;
}

// 保持 fd 所有权转换可用（socket2 -> OwnedFd）
#[allow(dead_code)]
fn _fd_check(fd: RawFd) -> std::os::fd::OwnedFd {
    unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
}
#[allow(dead_code)]
fn _into_raw(fd: std::os::fd::OwnedFd) -> RawFd {
    fd.into_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_roundtrip_v4() {
        let addr: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let (storage, _) = socket_to_sockaddr(addr);
        assert_eq!(sockaddr_to_socket(&storage).unwrap(), addr);
    }

    #[test]
    fn sockaddr_roundtrip_v6() {
        let addr: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
        let (storage, _) = socket_to_sockaddr(addr);
        assert_eq!(sockaddr_to_socket(&storage).unwrap(), addr);
    }
}
