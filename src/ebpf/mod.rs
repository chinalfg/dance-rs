//! eBPF 重定向加载器：原始 bpf() 系统调用加载 cgroup sock_addr 程序，
//! 把本机出站目标改写到 TProxy 端口，原始目标存 map 供入站查回。
//! 需要 root（CAP_BPF + CAP_SYS_ADMIN）与 cgroup v2；失败只告警不阻断启动。

pub mod prog;

use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::Mutex;

use crate::config::EbpfConfig;

const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_PROG_LOAD: u32 = 5;
const BPF_PROG_ATTACH: u32 = 8;
const BPF_PROG_DETACH: u32 = 9;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const MAP_HASH: u32 = 1;
const MAP_ARRAY: u32 = 2;

/// 原始目标（与 BPF 侧 struct orig_dst 布局一致，32 字节）。
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct OrigDst {
    family: u32,
    ip4: u32,
    ip6: [u32; 4],
    port_be: u32,
    proto: u32,
}

impl OrigDst {
    fn to_socket_addr(&self) -> Option<SocketAddr> {
        let port = u16::from_be(self.port_be as u16);
        if port == 0 {
            return None;
        }
        match self.family {
            2 => Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(u32::from_be(self.ip4))),
                port,
            )),
            10 => {
                let mut bytes = [0u8; 16];
                for (i, w) in self.ip6.iter().enumerate() {
                    bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
                }
                Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(bytes)), port))
            }
            _ => None,
        }
    }
}

/// 源五元组键（与 BPF 侧 struct src_key 布局一致，28 字节）。
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SrcKey {
    family: u32,
    ip4: u32,
    ip6: [u32; 4],
    port_be: u32,
}

fn bpf(cmd: u32, attr: &mut [u8; 128]) -> std::io::Result<RawFd> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as libc::c_int,
            attr.as_mut_ptr(),
            attr.len() as libc::c_uint,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret as RawFd)
    }
}

fn put_u32(attr: &mut [u8; 128], off: usize, v: u32) {
    attr[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}
fn put_u64(attr: &mut [u8; 128], off: usize, v: u64) {
    attr[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

fn map_create(map_type: u32, key_size: u32, value_size: u32, max_entries: u32) -> std::io::Result<RawFd> {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, map_type);
    put_u32(&mut attr, 4, key_size);
    put_u32(&mut attr, 8, value_size);
    put_u32(&mut attr, 12, max_entries);
    bpf(BPF_MAP_CREATE, &mut attr)
}

fn map_lookup<K, V: Default>(map_fd: RawFd, key: &K) -> Option<V> {
    let mut value = V::default();
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, map_fd as u32);
    put_u64(&mut attr, 8, key as *const K as u64);
    put_u64(&mut attr, 16, &mut value as *mut V as u64);
    bpf(BPF_MAP_LOOKUP_ELEM, &mut attr).ok().map(|_| value)
}

fn map_update<K, V>(map_fd: RawFd, key: &K, value: &V) -> std::io::Result<()> {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, map_fd as u32);
    put_u64(&mut attr, 8, key as *const K as u64);
    put_u64(&mut attr, 16, value as *const V as u64);
    put_u64(&mut attr, 24, 0); // BPF_ANY
    bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ())
}

/// 回填 map fd 重定位：ld_imm64 指令 src_reg=1（BPF_PSEUDO_MAP_FD），imm=fd。
fn patch_insns(insns: &[u64], relocs: &[(usize, u8)], map_fds: [RawFd; 3]) -> Vec<u64> {
    let mut out = insns.to_vec();
    for &(idx, map_id) in relocs {
        let fd = map_fds[map_id as usize] as u32 as u64;
        // 指令布局：opcode(8) dst(4) src(4) off(16) imm(32)，小端 u64
        out[idx] = (out[idx] & 0x0000_ffff_0000_00ff) | (1u64 << 12) | (fd << 32);
        if idx + 1 < out.len() {
            out[idx + 1] &= 0x0000_0000_ffff_ffff;
        }
    }
    out
}

fn prog_load(insns: &[u64], attach_type: u32, name: &str) -> std::io::Result<RawFd> {
    let license = CString::new("GPL").unwrap();
    let prog_name = CString::new(name).unwrap();
    let mut log_buf = vec![0u8; 16384];
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, BPF_PROG_TYPE_CGROUP_SOCK_ADDR);
    put_u32(&mut attr, 4, insns.len() as u32);
    put_u64(&mut attr, 8, insns.as_ptr() as u64);
    put_u64(&mut attr, 16, license.as_ptr() as u64);
    put_u32(&mut attr, 24, 1); // log_level
    put_u32(&mut attr, 28, log_buf.len() as u32);
    put_u64(&mut attr, 32, log_buf.as_mut_ptr() as u64);
    put_u32(&mut attr, 48, attach_type); // expected_attach_type
    // prog_name 在偏移 72（16 字节）
    let name_bytes = prog_name.as_bytes_with_nul();
    let n = name_bytes.len().min(16);
    attr[72..72 + n].copy_from_slice(&name_bytes[..n]);
    match bpf(BPF_PROG_LOAD, &mut attr) {
        Ok(fd) => Ok(fd),
        Err(e) => {
            let log = String::from_utf8_lossy(&log_buf);
            let log = log.trim_end_matches('\0').trim();
            if !log.is_empty() {
                tracing::warn!("eBPF verifier log ({name}): {log}");
            }
            Err(e)
        }
    }
}

fn prog_attach(prog_fd: RawFd, cgroup_fd: RawFd, attach_type: u32) -> std::io::Result<()> {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, cgroup_fd as u32); // target_fd
    put_u32(&mut attr, 4, prog_fd as u32); // attach_bpf_fd
    put_u32(&mut attr, 8, attach_type);
    put_u32(&mut attr, 12, 0); // attach_flags
    bpf(BPF_PROG_ATTACH, &mut attr).map(|_| ())
}

fn prog_detach(cgroup_fd: RawFd, attach_type: u32) {
    let mut attr = [0u8; 128];
    put_u32(&mut attr, 0, cgroup_fd as u32);
    put_u32(&mut attr, 8, attach_type);
    let _ = bpf(BPF_PROG_DETACH, &mut attr);
}

/// 已加载的 eBPF 重定向（持有全部 fd，Drop 时 detach 并关闭）。
pub struct EbpfRedirect {
    cgroup_fd: RawFd,
    prog_fds: Vec<(RawFd, u32)>,
    orig_map: RawFd,
    src_map: RawFd,
    cfg_map: RawFd,
}

impl Drop for EbpfRedirect {
    fn drop(&mut self) {
        for &(fd, attach) in &self.prog_fds {
            prog_detach(self.cgroup_fd, attach);
            unsafe { libc::close(fd) };
        }
        for fd in [self.orig_map, self.src_map, self.cfg_map, self.cgroup_fd] {
            unsafe { libc::close(fd) };
        }
    }
}

impl EbpfRedirect {
    /// 按 TCP 连接的 socket cookie 查原始目标。
    pub fn orig_by_cookie(&self, cookie: u64) -> Option<SocketAddr> {
        map_lookup::<u64, OrigDst>(self.orig_map, &cookie)?.to_socket_addr()
    }

    /// 按 UDP 源地址查原始目标（sendmsg 钩子写入）。
    pub fn orig_by_src(&self, src: SocketAddr) -> Option<SocketAddr> {
        let mut key = SrcKey::default();
        match src {
            SocketAddr::V4(a) => {
                key.family = 2;
                key.ip4 = u32::from_ne_bytes(a.ip().octets());
            }
            SocketAddr::V6(a) => {
                key.family = 10;
                let bytes = a.ip().octets();
                for i in 0..4 {
                    key.ip6[i] = u32::from_ne_bytes(bytes[i * 4..i * 4 + 4].try_into().ok()?);
                }
            }
        }
        key.port_be = u16::to_be(src.port()) as u32;
        map_lookup::<SrcKey, OrigDst>(self.src_map, &key)?.to_socket_addr()
    }
}

static ACTIVE: Mutex<Option<EbpfRedirect>> = Mutex::new(None);

/// 当前生效的 eBPF 重定向原始目标查询（TProxy 入站用）。
pub fn orig_by_cookie(cookie: u64) -> Option<SocketAddr> {
    ACTIVE.lock().ok()?.as_ref()?.orig_by_cookie(cookie)
}
pub fn orig_by_src(src: SocketAddr) -> Option<SocketAddr> {
    ACTIVE.lock().ok()?.as_ref()?.orig_by_src(src)
}
pub fn is_active() -> bool {
    ACTIVE.lock().map(|g| g.is_some()).unwrap_or(false)
}

/// 加载并挂载 eBPF 重定向；重复调用先卸载旧的。
pub fn start(cfg: &EbpfConfig, tproxy_port: u16) -> anyhow::Result<()> {
    stop();
    let cgroup_path = cfg
        .cgroup_path
        .clone()
        .unwrap_or_else(|| "/sys/fs/cgroup".to_string());
    let cgroup_c = CString::new(cgroup_path.clone())?;
    let cgroup_fd = unsafe { libc::open(cgroup_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    if cgroup_fd < 0 {
        anyhow::bail!(
            "open cgroup {cgroup_path} failed: {}（需要 cgroup v2）",
            std::io::Error::last_os_error()
        );
    }
    let result = load_all(cfg, tproxy_port, cgroup_fd);
    match result {
        Ok(handle) => {
            tracing::info!(
                "eBPF redirect active: cgroup={cgroup_path} -> tproxy :{tproxy_port}"
            );
            *ACTIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
            Ok(())
        }
        Err(e) => {
            unsafe { libc::close(cgroup_fd) };
            Err(e)
        }
    }
}

fn load_all(cfg: &EbpfConfig, tproxy_port: u16, cgroup_fd: RawFd) -> anyhow::Result<EbpfRedirect> {
    let orig_map = map_create(MAP_HASH, 8, 32, 65536)
        .map_err(|e| anyhow::anyhow!("eBPF map create failed: {e}（需要 root/CAP_BPF）"))?;
    let src_map = map_create(MAP_HASH, 28, 32, 65536)?;
    let cfg_map = map_create(MAP_ARRAY, 4, 16, 1)?;
    // cfg: tproxy_port_be / own_pid / bypass_uid / bypass_uid_on
    let cfg_val: [u32; 4] = [
        u16::to_be(tproxy_port) as u32,
        std::process::id(),
        cfg.bypass_uid.unwrap_or(0),
        cfg.bypass_uid.is_some() as u32,
    ];
    map_update(cfg_map, &0u32, &cfg_val)?;

    let map_fds = [orig_map, src_map, cfg_map];
    let programs: [(&str, &[u64], &[(usize, u8)], u32); 6] = [
        ("dance_connect4", prog::CONNECT4_INSNS, prog::CONNECT4_RELOCS, prog::CONNECT4_ATTACH),
        ("dance_connect6", prog::CONNECT6_INSNS, prog::CONNECT6_RELOCS, prog::CONNECT6_ATTACH),
        ("dance_sendmsg4", prog::SENDMSG4_INSNS, prog::SENDMSG4_RELOCS, prog::SENDMSG4_ATTACH),
        ("dance_sendmsg6", prog::SENDMSG6_INSNS, prog::SENDMSG6_RELOCS, prog::SENDMSG6_ATTACH),
        ("dance_recvmsg4", prog::RECVMSG4_INSNS, prog::RECVMSG4_RELOCS, prog::RECVMSG4_ATTACH),
        ("dance_recvmsg6", prog::RECVMSG6_INSNS, prog::RECVMSG6_RELOCS, prog::RECVMSG6_ATTACH),
    ];
    let mut prog_fds = Vec::new();
    for (name, insns, relocs, attach) in programs {
        let patched = patch_insns(insns, relocs, map_fds);
        let fd = prog_load(&patched, attach, name)
            .map_err(|e| anyhow::anyhow!("eBPF prog {name} load failed: {e}"))?;
        prog_attach(fd, cgroup_fd, attach)
            .map_err(|e| anyhow::anyhow!("eBPF prog {name} attach failed: {e}"))?;
        prog_fds.push((fd, attach));
    }
    Ok(EbpfRedirect {
        cgroup_fd,
        prog_fds,
        orig_map,
        src_map,
        cfg_map,
    })
}

/// 卸载 eBPF 重定向（detach 全部程序）。
pub fn stop() {
    if let Ok(mut guard) = ACTIVE.lock() {
        if guard.take().is_some() {
            tracing::info!("eBPF redirect stopped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orig_dst_v4() {
        let o = OrigDst {
            family: 2,
            ip4: u32::from_ne_bytes([1, 2, 3, 4]),
            port_be: u16::to_be(443) as u32,
            ..Default::default()
        };
        assert_eq!(o.to_socket_addr().unwrap().to_string(), "1.2.3.4:443");
    }

    #[test]
    fn orig_dst_v6() {
        let ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let bytes = ip.octets();
        let mut ip6 = [0u32; 4];
        for i in 0..4 {
            ip6[i] = u32::from_ne_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let o = OrigDst {
            family: 10,
            ip6,
            port_be: u16::to_be(53) as u32,
            ..Default::default()
        };
        assert_eq!(o.to_socket_addr().unwrap().to_string(), "[2606:4700:4700::1111]:53");
    }

    #[test]
    fn patch_reloc_sets_pseudo_map_fd() {
        let insns = [0x0000_0000_0000_0118u64, 0];
        let out = patch_insns(&insns, &[(0, 1)], [10, 42, 11]);
        assert_eq!(out[0] & 0xff, 0x18); // opcode ld_imm64
        assert_eq!((out[0] >> 12) & 0xf, 1); // src_reg = BPF_PSEUDO_MAP_FD
        assert_eq!((out[0] >> 32) as u32, 42); // imm = map fd
        assert_eq!(out[1], 0);
    }

    #[test]
    fn programs_nonempty_with_relocs() {
        for (insns, relocs) in [
            (prog::CONNECT4_INSNS, prog::CONNECT4_RELOCS),
            (prog::CONNECT6_INSNS, prog::CONNECT6_RELOCS),
            (prog::SENDMSG4_INSNS, prog::SENDMSG4_RELOCS),
            (prog::SENDMSG6_INSNS, prog::SENDMSG6_RELOCS),
            (prog::RECVMSG4_INSNS, prog::RECVMSG4_RELOCS),
            (prog::RECVMSG6_INSNS, prog::RECVMSG6_RELOCS),
        ] {
            assert!(insns.len() > 10);
            assert!(!relocs.is_empty());
            for &(idx, _) in relocs {
                assert_eq!(insns[idx] & 0xff, 0x18, "reloc must point at ld_imm64");
            }
        }
    }
}
