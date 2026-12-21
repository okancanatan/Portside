use anyhow::{Context, Result, bail};
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState, get_sockets_info};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, Signal, System, UpdateKind};

#[derive(Debug, Clone, Serialize)]
pub struct Service {
    pub id: String,
    pub address: SocketAddr,
    pub protocol: String,
    pub processes: Vec<Process>,
    pub owner_pids: Vec<u32>,
    pub name: String,
    pub technology: Option<String>,
    pub classification: String,
    pub local_url: Option<String>,
    pub http_status: Option<u16>,
    pub status: String,
    pub connections: Vec<Connection>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Connection {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct Process {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub executable: Option<PathBuf>,
    pub command: Vec<String>,
    pub project_directory: Option<PathBuf>,
    pub started_at: u64,
    pub uptime_seconds: u64,
    pub cpu_percent: Option<f32>,
    pub memory_bytes: u64,
}
pub struct Discovery {
    system: System,
    sampled: Option<Instant>,
    client: reqwest::blocking::Client,
}
impl Discovery {
    pub fn new() -> Result<Self> {
        Ok(Self {
            system: System::new(),
            sampled: None,
            client: reqwest::blocking::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_millis(250))
                .build()?,
        })
    }
    pub fn scan(&mut self) -> Result<Vec<Service>> {
        self.scan_with_probe(true)
    }
    pub fn scan_unprobed(&mut self) -> Result<Vec<Service>> {
        self.scan_with_probe(false)
    }
    fn scan_with_probe(&mut self, probe: bool) -> Result<Vec<Service>> {
        let sockets = get_sockets_info(AddressFamilyFlags::all(), ProtocolFlags::all())
            .context("Cannot enumerate local sockets (OS permissions may limit discovery)")?;
        let cpu_ready = self
            .sampled
            .is_some_and(|t| t.elapsed() >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        let previous: BTreeMap<_, _> = self
            .system
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.start_time()))
            .collect();
        self.system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_cmd(UpdateKind::Always)
                .with_exe(UpdateKind::Always)
                .with_cwd(UpdateKind::Always),
        );
        self.sampled = Some(Instant::now());
        let mut services: BTreeMap<String, Service> = BTreeMap::new();
        for socket in &sockets {
            let (protocol, address) = match &socket.protocol_socket_info {
                ProtocolSocketInfo::Tcp(tcp) if tcp.state == TcpState::Listen => {
                    ("tcp", SocketAddr::new(tcp.local_addr, tcp.local_port))
                }
                ProtocolSocketInfo::Udp(udp) => {
                    ("udp", SocketAddr::new(udp.local_addr, udp.local_port))
                }
                _ => continue,
            };
            if address.port() == 0 {
                continue;
            }
            let id = format!("{protocol}/{address}");
            let service = services.entry(id.clone()).or_insert_with(|| Service {
                id,
                address,
                protocol: protocol.into(),
                processes: vec![],
                owner_pids: vec![],
                connections: vec![],
                name: "Unknown service".into(),
                technology: None,
                classification: "application".into(),
                local_url: None,
                http_status: None,
                status: if protocol == "tcp" {
                    "listening"
                } else {
                    "bound"
                }
                .into(),
            });
            for &pid in &socket.associated_pids {
                if !service.owner_pids.contains(&pid) {
                    service.owner_pids.push(pid);
                    service.owner_pids.sort_unstable();
                }
                if service.processes.iter().any(|p| p.pid == pid) {
                    continue;
                }
                if let Some(p) = self.system.process(Pid::from_u32(pid)) {
                    service.processes.push(Process {
                        pid,
                        parent_pid: p.parent().map(|p| p.as_u32()),
                        name: p.name().to_string_lossy().into_owned(),
                        executable: p.exe().map(Path::to_path_buf),
                        command: p
                            .cmd()
                            .iter()
                            .map(|s| s.to_string_lossy().into_owned())
                            .collect(),
                        project_directory: p.cwd().and_then(project_directory),
                        started_at: p.start_time(),
                        uptime_seconds: p.run_time(),
                        cpu_percent: (cpu_ready && previous.get(&pid) == Some(&p.start_time()))
                            .then(|| p.cpu_usage()),
                        memory_bytes: p.memory(),
                    });
                }
            }
        }
        let mut result: Vec<_> = services.into_values().collect();
        // At most eight simultaneous local probes; discovery never blocks the UI thread.
        let chunk_size = result.len().div_ceil(8).max(1);
        std::thread::scope(|scope| {
            for chunk in result.chunks_mut(chunk_size) {
                let client = &self.client;
                let sockets = &sockets;
                scope.spawn(move || {
                    for service in chunk {
                        identify(service);
                        service.connections = sockets
                            .iter()
                            .filter(|s| {
                                s.associated_pids
                                    .iter()
                                    .any(|pid| service.processes.iter().any(|p| p.pid == *pid))
                            })
                            .filter_map(|s| match &s.protocol_socket_info {
                                ProtocolSocketInfo::Tcp(tcp) if tcp.state != TcpState::Listen => {
                                    Some(Connection {
                                        local: SocketAddr::new(tcp.local_addr, tcp.local_port),
                                        remote: SocketAddr::new(tcp.remote_addr, tcp.remote_port),
                                        state: format!("{:?}", tcp.state),
                                    })
                                }
                                _ => None,
                            })
                            .collect();
                        if !probe {
                            continue;
                        }
                        // Probe loopback only; never scan the LAN or follow redirects.
                        if service.protocol != "tcp"
                            || !(service.address.ip().is_loopback()
                                || service.address.ip().is_unspecified())
                            || service.classification == "database"
                        {
                            continue;
                        }
                        let url = format!("http://{}", connect_address(service.address));
                        if let Ok(response) = client.head(&url).send() {
                            service.local_url = Some(url);
                            service.http_status = Some(response.status().as_u16());
                            if service.classification != "development server" {
                                service.classification = if response
                                    .headers()
                                    .get("content-type")
                                    .and_then(|h| h.to_str().ok())
                                    .is_some_and(|h| h.contains("application/json"))
                                {
                                    "API"
                                } else {
                                    "website"
                                }
                                .into();
                            }
                        }
                    }
                });
            }
        });
        result.sort_by_key(|s| (s.address.port(), s.id.clone()));
        Ok(result)
    }
}
pub fn connect_address(mut address: SocketAddr) -> SocketAddr {
    if address.ip().is_unspecified() {
        address.set_ip(if address.is_ipv4() {
            IpAddr::from([127, 0, 0, 1])
        } else {
            IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])
        });
    }
    address
}
fn project_directory(cwd: &Path) -> Option<PathBuf> {
    cwd.ancestors()
        .find(|p| {
            [
                "package.json",
                "Cargo.toml",
                "pyproject.toml",
                "go.mod",
                "composer.json",
                ".git",
            ]
            .iter()
            .any(|marker| p.join(marker).exists())
        })
        .map(Path::to_path_buf)
}
fn identify(service: &mut Service) {
    let Some(p) = service.processes.first() else {
        return;
    };
    service.name = p.name.clone();
    let executable_name = p.name.to_lowercase();
    if ["postgres", "mysqld", "mariadbd", "redis-server", "mongod"]
        .iter()
        .any(|n| executable_name.starts_with(n))
    {
        service.classification = "database".into();
        service.technology = Some(p.name.clone());
        return;
    }
    if ["sshd", "systemd", "launchd", "svchost.exe"].contains(&executable_name.as_str()) {
        service.classification = "system service".into();
    }
    let command = p.command.join(" ").to_lowercase();
    for (needle, label) in [
        ("next", "Next.js"),
        ("vite", "Vite"),
        ("uvicorn", "ASGI"),
        ("gunicorn", "WSGI"),
        ("http.server", "Python HTTP"),
        ("webpack", "Webpack"),
    ] {
        if command
            .split(|c: char| !c.is_alphanumeric() && c != '.')
            .any(|part| part == needle)
        {
            service.technology = Some(label.into());
            service.classification = "development server".into();
            break;
        }
    }
    if let Some(directory) = &p.project_directory {
        // A package name identifies the project, not which framework owns this socket.
        if let Ok(file) = std::fs::File::open(directory.join("package.json")) {
            use std::io::Read;
            let mut bytes = vec![];
            if file.take(1024 * 1024 + 1).read_to_end(&mut bytes).is_ok()
                && bytes.len() <= 1024 * 1024
                && let Ok(package) = serde_json::from_slice::<serde_json::Value>(&bytes)
                && let Some(name) = package["name"].as_str()
            {
                service.name = name.into();
            }
        }
    }
}
pub fn terminate(process: &Process) -> Result<()> {
    let mut system = System::new();
    let pid = Pid::from_u32(process.pid);
    system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    let current = system.process(pid).context("Process already stopped")?;
    if current.start_time() != process.started_at {
        bail!("PID was reused; refresh before terminating");
    }
    if process.pid == std::process::id() {
        bail!("Portside cannot terminate itself");
    }
    if !current
        .kill_with(Signal::Term)
        .unwrap_or_else(|| current.kill())
    {
        bail!(
            "Operating system refused to terminate process {}",
            process.pid
        );
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovers_socket_lifecycle_and_udp() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut discovery = Discovery::new().unwrap();
        let services = discovery.scan().unwrap();
        let service = services
            .iter()
            .find(|s| s.address == address && s.protocol == "tcp")
            .unwrap();
        assert!(
            service
                .processes
                .iter()
                .any(|p| p.pid == std::process::id())
        );
        assert!(
            services
                .iter()
                .any(|s| s.address == udp.local_addr().unwrap() && s.protocol == "udp")
        );
        drop(listener);
        assert!(
            !discovery
                .scan()
                .unwrap()
                .iter()
                .any(|s| s.address == address && s.protocol == "tcp")
        );
    }
    #[test]
    fn wildcard_urls_are_connectable() {
        assert_eq!(
            connect_address("0.0.0.0:1234".parse().unwrap()).to_string(),
            "127.0.0.1:1234"
        );
        assert_eq!(
            connect_address("[::]:1234".parse().unwrap()).to_string(),
            "[::1]:1234"
        );
    }
}
