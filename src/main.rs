//! dance-rs CLI：兼容 App 外部内核契约 `-d <dir> -f <yaml>` 与 `-v`。

/// SIGTERM/SIGINT 清理：eBPF cgroup 程序 attach 后不随进程退出自动
/// detach（挂载持有引用），不处理信号直接被杀会留下重定向指向已死的
/// tproxy 端口、全机断网。主线程先阻塞信号（子线程继承掩码），专用
/// 线程 sigwait 收到后 detach eBPF 再退出。kill -9 仍无法清理，
/// 下次 eBPF 启动 attach 会替换旧程序。
#[cfg(unix)]
fn spawn_signal_cleanup() {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        std::thread::spawn(move || {
            let mut sig: libc::c_int = 0;
            if libc::sigwait(&set, &mut sig) == 0 {
                tracing::info!("received signal {sig}, detaching eBPF and exiting");
                dance_rs::ebpf::stop();
                std::process::exit(0);
            }
        });
    }
}

fn main() -> anyhow::Result<()> {
    dance_rs::logs::init_tracing();
    #[cfg(unix)]
    spawn_signal_cleanup();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("dance-rs {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let mut config_file: Option<std::path::PathBuf> = None;
    let mut home_dir: Option<std::path::PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--directory" => {
                if let Some(v) = args.get(i + 1) {
                    home_dir = Some(std::path::PathBuf::from(v));
                }
                i += 2;
            }
            "-f" | "--config-file" => {
                if let Some(v) = args.get(i + 1) {
                    config_file = Some(std::path::PathBuf::from(v));
                }
                i += 2;
            }
            other if !other.starts_with('-') => {
                config_file = Some(std::path::PathBuf::from(other));
                i += 1;
            }
            _ => i += 1,
        }
    }
    let path = config_file.unwrap_or_else(|| std::path::PathBuf::from("config.yaml"));
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    if let Some(dir) = home_dir {
        let _ = std::fs::create_dir_all(&dir);
        if let Err(e) = std::env::set_current_dir(&dir) {
            tracing::warn!("set working directory to {} failed: {e}", dir.display());
        }
    }
    let text = std::fs::read_to_string(&path)?;
    if args.iter().any(|a| a == "-t" || a == "--test-config") {
        let cfg = dance_rs::config::Config::from_str(&text)?;
        let unsupported = cfg
            .proxies
            .iter()
            .filter(|p| matches!(p, dance_rs::config::Proxy::Unsupported { .. }))
            .count();
        let unknown_rules = cfg
            .rules
            .iter()
            .filter(|r| r.kind == dance_rs::config::RuleKind::Unknown)
            .count();
        println!(
            "配置校验通过：{} 个节点（可用 {}，跳过 {}）、{} 个代理组、{} 条规则（未知 {}）",
            cfg.proxies.len(),
            cfg.proxies.len() - unsupported,
            unsupported,
            cfg.proxy_groups.len(),
            cfg.rules.len(),
            unknown_rules
        );
        for w in &cfg.warnings {
            println!("  [WARN] {w}");
        }
        return Ok(());
    }
    dance_rs::run_standalone(&text)
}
