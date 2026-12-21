use crate::{application::ApprovedApplication, config::Config, proxy::Proxy};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize)]
pub struct ShareStatus {
    pub service_id: String,
    pub provider: String,
    pub public_url: Option<String>,
    pub connection: String,
    pub error: Option<String>,
    pub public_reachable: Option<bool>,
    pub logs: Vec<String>,
}
struct Tunnel {
    child: Child,
    keepalive: Option<ChildStdin>,
    _config: tempfile::NamedTempFile,
    messages: Receiver<String>,
    status: ShareStatus,
    started: Instant,
    _lease: Option<std::fs::File>,
    proxy: Proxy,
    health: Option<Receiver<Result<bool, String>>>,
    last_probe: Option<Instant>,
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        self.keepalive.take();
        let _ = self.child.wait();
    }
}
#[derive(Default)]
pub struct Sharing {
    tunnels: BTreeMap<String, Tunnel>,
}
impl Sharing {
    pub fn start_application(
        &mut self,
        app: ApprovedApplication,
        provider: &str,
        config: &Config,
    ) -> Result<ShareStatus> {
        let provider = if provider == "express" {
            "quick"
        } else {
            provider
        };
        app.verify_current()?;
        let service = &app.primary;
        if let Some(tunnel) = self.tunnels.get_mut(&service.id) {
            if tunnel.child.try_wait()?.is_none() {
                bail!("Already sharing this listener; stop it first");
            }
            self.tunnels.remove(&service.id);
        }
        let url = service.local_url.as_ref().context(
            "Only verified local HTTP websites can be shared; TCP/UDP forwarding is unavailable",
        )?;
        // Revalidate the selected web endpoint without scanning every listener again.
        reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(1))
            .redirect(reqwest::redirect::Policy::none())
            .build()?
            .head(url)
            .send()
            .context("Selected HTTP website is no longer responding")?;
        if provider == "codewhere-redirect" || provider == "codewhere-direct" {
            bail!(
                "Account Redirect metadata is managed separately from the local Express transport. Direct remains disabled; Express and Custom Domain remain available"
            );
        }
        let executable = crate::cloudflared::find()?;
        let proxy = Proxy::start(app.clone())?;
        let url = format!("http://{}", proxy.address);
        let mut lease = None;
        let mut file = tempfile::NamedTempFile::new()?;
        let public_url;
        let configuration = if provider == "quick" {
            public_url = None;
            serde_json::json!({"url":url})
        } else {
            let named = config
                .providers
                .get(provider)
                .context("Unknown provider; configure it with portside provider add")?;
            named.validate()?;
            let directory = crate::config::path()?
                .parent()
                .unwrap()
                .join("tunnel-locks");
            std::fs::create_dir_all(&directory)?;
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(directory.join(format!("{}.lock", named.tunnel)))?;
            file.try_lock()
                .context("This named tunnel is already running in another Portside session")?;
            lease = Some(file);
            public_url = Some(format!("https://{}", named.hostname));
            serde_json::json!({"tunnel":named.tunnel,"credentials-file":named.credentials,
                "ingress":[{"hostname":named.hostname,"service":url},{"service":"http_status:404"}]})
        };
        serde_json::to_writer(&mut file, &configuration)?;
        file.flush()?;
        let mut command = Command::new(std::env::current_exe()?);
        command.arg("__tunnel").arg(executable).arg("--");
        command
            .args(["tunnel", "--config"])
            .arg(file.path())
            .arg("--no-autoupdate")
            .args(["--metrics", "127.0.0.1:0"]);
        // Inherited tunnel tokens or URLs must not override the selected local configuration.
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("TUNNEL_") {
                command.env_remove(key);
            }
        }
        if provider == "quick" {
            command.arg("--url").arg(&url);
        } else {
            command.arg("run").arg(&config.providers[provider].tunnel);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("Cannot start cloudflared; install it and make it available on PATH")?;
        let keepalive = child.stdin.take();
        let stderr = child
            .stderr
            .take()
            .context("Missing tunnel diagnostics pipe")?;
        let (tx, rx) = mpsc::sync_channel(128);
        thread::spawn(move || {
            // Bound each diagnostic record even if a child emits a malformed line.
            let mut reader = BufReader::new(stderr);
            loop {
                let mut line = Vec::new();
                match reader.by_ref().take(8192).read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let _ = tx.try_send(String::from_utf8_lossy(&line).into_owned());
                    }
                }
            }
        });
        let status = ShareStatus {
            service_id: service.id.clone(),
            provider: provider.into(),
            public_url,
            connection: "connecting".into(),
            error: None,
            public_reachable: None,
            logs: vec!["Application runs on this device; keep it online. Stop Sharing ends this session’s tunnel.".into()],
        };
        self.tunnels.insert(
            service.id.clone(),
            Tunnel {
                child,
                keepalive,
                _config: file,
                messages: rx,
                status: status.clone(),
                started: Instant::now(),
                _lease: lease,
                proxy,
                health: None,
                last_probe: None,
            },
        );
        Ok(status)
    }
    pub fn statuses(&mut self) -> Vec<ShareStatus> {
        for tunnel in self.tunnels.values_mut() {
            for line in tunnel.messages.try_iter() {
                if tunnel.status.logs.len() >= 128 {
                    tunnel.status.logs.remove(0);
                }
                tunnel.status.logs.push(crate::clean(&line));
                if let Some(url) = quick_url(&line) {
                    tunnel.status.public_url = Some(url);
                }
                if line.contains("Registered tunnel connection") {
                    tunnel.status.connection = "connected".into();
                    tunnel.status.error = None;
                }
                if line.contains("Unregistered tunnel connection")
                    || line.contains("Retrying connection")
                {
                    tunnel.status.connection = "reconnecting".into();
                }
                if line.contains(" ERR ") {
                    tunnel.status.error = Some(crate::clean(&line));
                }
            }
            if let Some(error) = tunnel.proxy.binding_error() {
                tunnel.keepalive.take();
                tunnel.status.connection = "stopping".into();
                tunnel.status.public_reachable = None;
                tunnel.status.error = Some(error);
            }
            match tunnel.child.try_wait() {
                Ok(Some(code)) => {
                    tunnel.status.connection = "stopped".into();
                    if tunnel.proxy.binding_error().is_none() {
                        tunnel.status.error = Some(format!("cloudflared exited: {code}"));
                    }
                }
                Err(error) => {
                    tunnel.status.connection = "unknown".into();
                    tunnel.status.error = Some(error.to_string());
                }
                _ => {
                    if tunnel.started.elapsed() > Duration::from_secs(45)
                        && tunnel.status.connection == "connecting"
                    {
                        tunnel.status.error = Some(
                            "Still connecting; check internet access and cloudflared configuration"
                                .into(),
                        );
                    }
                }
            }
        }
        for tunnel in self.tunnels.values_mut() {
            if let Some(result) = tunnel.health.as_ref().and_then(|rx| rx.try_recv().ok()) {
                tunnel.health = None;
                match result {
                    Ok(reachable) => {
                        tunnel.status.public_reachable = Some(reachable);
                        if reachable
                            && tunnel
                                .status
                                .error
                                .as_ref()
                                .is_some_and(|e| e.starts_with("Public transport check"))
                        {
                            tunnel.status.error = None;
                        }
                        if !reachable {
                            tunnel.status.error=Some("Public transport check failed; inspect logs or retry after DNS propagation".into());
                        }
                    }
                    Err(error) => {
                        tunnel.status.public_reachable = Some(false);
                        tunnel.status.error = Some(error);
                    }
                }
            }
            if tunnel.status.connection == "connected"
                && tunnel.health.is_none()
                && tunnel
                    .last_probe
                    .is_none_or(|t| t.elapsed() > Duration::from_secs(15))
                && let Some(url) = tunnel.status.public_url.clone()
            {
                let (tx, rx) = mpsc::sync_channel(1);
                let path = tunnel.proxy.health_path.clone();
                let marker = tunnel.proxy.marker.clone();
                tunnel.health = Some(rx);
                tunnel.last_probe = Some(Instant::now());
                thread::spawn(move || {
                    let result = (|| -> Result<bool> {
                        let client = reqwest::blocking::Client::builder()
                            .no_proxy()
                            .redirect(reqwest::redirect::Policy::none())
                            .timeout(Duration::from_secs(5))
                            .build()?;
                        let response = client.get(format!("{url}{path}")).send()?;
                        if !response.status().is_success() {
                            return Ok(false);
                        }
                        let mut body = String::new();
                        response.take(256).read_to_string(&mut body)?;
                        Ok(body == marker)
                    })()
                    .map_err(|_| {
                        "Public transport check could not reach this device's proxy".into()
                    });
                    let _ = tx.send(result);
                });
            }
            if tunnel.status.connection != "connected" {
                tunnel.status.public_reachable = None;
            }
            for message in tunnel.proxy.logs() {
                if !tunnel.status.logs.contains(&message) {
                    if tunnel.status.logs.len() >= 128 {
                        tunnel.status.logs.remove(0);
                    }
                    tunnel.status.logs.push(message);
                }
            }
        }
        self.tunnels.values().map(|t| t.status.clone()).collect()
    }
    pub fn stop(&mut self, id: &str) -> Result<()> {
        let mut tunnel = self
            .tunnels
            .remove(id)
            .context("This Portside session does not own a share for that listener")?;
        tunnel.keepalive.take();
        tunnel.child.wait()?;
        Ok(())
    }
}
fn quick_url(line: &str) -> Option<String> {
    line.split_whitespace().find_map(|part| {
        let url = reqwest::Url::parse(part).ok()?;
        let host = url.host_str()?;
        let slug = host.strip_suffix(".trycloudflare.com")?;
        (url.scheme() == "https"
            && !slug.is_empty()
            && !slug.contains('.')
            && slug
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
        .then(|| format!("https://{host}"))
    })
}
pub fn supervise(executable: std::path::PathBuf, arguments: Vec<std::ffi::OsString>) -> Result<()> {
    let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flag = alive.clone();
    ctrlc::set_handler(move || flag.store(false, std::sync::atomic::Ordering::Relaxed))?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut byte = [0];
        let _ = std::io::stdin().read(&mut byte);
        let _ = tx.send(());
    });
    let mut child = Command::new(executable)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                bail!("cloudflared exited: {status}");
            }
            return Ok(());
        }
        if rx.try_recv().is_ok() || !alive.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = child.kill();
            child.wait()?;
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
}
pub fn provider_info() -> serde_json::Value {
    let found = crate::cloudflared::find();
    let error = found.as_ref().err().map(|e| format!("{e:#}"));
    let executable = found.ok();
    let version = executable
        .as_ref()
        .and_then(|p| crate::cloudflared::version(p).ok());
    serde_json::json!({"cloudflared":version,"cloudflared_error":error,"executable":executable,"detected_files":crate::config::cloudflared_files(),
        "methods":[{"id":"express","name":"Express — Recommended","available":true,"account_required":false},
        {"id":"codewhere-redirect","name":"Codewhere Redirect","available":false,"reason":"production not commissioned; authorized loopback development supported"},
        {"id":"codewhere-direct","name":"Direct Codewhere Link","available":false,"reason":"gateway contract and isolation verification pending"},
        {"id":"custom","name":"Custom Domain","available":true,"account_required":false}],
        "mode":"live HTTP tunnel; application runs on this device, not a deployment"})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extract_only_provider_urls() {
        assert_eq!(
            quick_url("INF | https://tidal-demo.trycloudflare.com |"),
            Some("https://tidal-demo.trycloudflare.com".into())
        );
        for line in [
            "https://trycloudflare.com",
            "https://x.trycloudflare.com.evil.com",
            "http://x.trycloudflare.com",
            "https://x.y.trycloudflare.com",
        ] {
            assert!(quick_url(line).is_none());
        }
    }
}
