use anyhow::{Context, Result, bail};
use directories::{BaseDirs, ProjectDirs};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io::Write, path::PathBuf};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Provider {
    pub tunnel: String,
    pub hostname: String,
    pub credentials: PathBuf,
}
impl Provider {
    pub fn validate(&self) -> Result<()> {
        if self.tunnel.len() != 36
            || !self.tunnel.chars().enumerate().all(|(i, c)| {
                if [8, 13, 18, 23].contains(&i) {
                    c == '-'
                } else {
                    c.is_ascii_hexdigit()
                }
            })
        {
            bail!("Tunnel must be its UUID, not a token or shell command");
        }
        validate_hostname(&self.hostname)?;
        let hostname = self.hostname.to_ascii_lowercase();
        if hostname == "codewhere.dev" || hostname.ends_with(".codewhere.dev") {
            bail!(
                "Codewhere hostnames require the verified Codewhere integration and cookie-isolation audit; use Express or an independently isolated domain"
            );
        }
        if !self.credentials.is_absolute() || !self.credentials.is_file() {
            bail!(
                "Credentials must be an existing absolute path to a cloudflared tunnel credential file"
            );
        }
        Ok(())
    }
}
pub fn validate_hostname(host: &str) -> Result<()> {
    if host.len() > 253
        || !host.contains('.')
        || host.parse::<std::net::IpAddr>().is_ok()
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        bail!("Use a DNS hostname you own, without a scheme, port, wildcard or path");
    }
    Ok(())
}
#[derive(Default, Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub update_checks: bool,
    pub providers: BTreeMap<String, Provider>,
    #[serde(default)]
    pub application_routes: BTreeMap<String, Vec<crate::application::Route>>,
}
pub fn path() -> Result<PathBuf> {
    Ok(ProjectDirs::from("dev", "portside", "portside")
        .context("Cannot locate user configuration directory")?
        .config_dir()
        .join("config.json"))
}
impl Config {
    pub fn load() -> Result<Self> {
        let path = path()?;
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("Invalid configuration: {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
    pub fn update(change: impl FnOnce(&mut Self) -> Result<()>) -> Result<Self> {
        let path = path()?;
        std::fs::create_dir_all(path.parent().unwrap())?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("lock"))?;
        lock.lock()?;
        let mut config = Self::load()?;
        change(&mut config)?;
        config.save()?;
        Ok(config)
    }
    fn save(&self) -> Result<()> {
        let path = path()?;
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer_pretty(&mut temp, self)?;
        temp.write_all(b"\n")?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }
}
pub fn cloudflared_files() -> Vec<PathBuf> {
    let Some(base) = BaseDirs::new() else {
        return vec![];
    };
    let directory = base.home_dir().join(".cloudflared");
    fs::read_dir(directory)
        .into_iter()
        .flatten()
        .filter_map(|p| p.ok())
        .map(|p| p.path())
        .filter(|p| {
            matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("json" | "yml" | "yaml")
            )
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unisolated_codewhere_custom_hostnames() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let provider = Provider {
            tunnel: "00000000-0000-0000-0000-000000000000".into(),
            hostname: "test.codewhere.dev".into(),
            credentials: file.path().into(),
        };
        assert!(
            provider
                .validate()
                .unwrap_err()
                .to_string()
                .contains("cookie-isolation audit")
        );
    }
    #[test]
    fn domain_validation() {
        for host in [
            "localhost",
            "https://site.example",
            "*.example.com",
            "bad.example/path",
            "-bad.example",
            "127.0.0.1",
            "x..com",
        ] {
            assert!(validate_hostname(host).is_err(), "{host}");
        }
        assert!(validate_hostname("preview.example.com").is_ok());
    }
}
