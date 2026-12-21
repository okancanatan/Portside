use anyhow::{Context, Result, bail, ensure};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const REPOSITORY: &str = "https://api.github.com/repos/cloudflare/cloudflared";
const MAX_DOWNLOAD: u64 = 128 * 1024 * 1024;
pub const TERMS: &str = "Express uses Cloudflare Quick Tunnels for temporary development previews. No uptime guarantee; 200 in-flight requests; no server-sent events. Cloudflare terms: https://www.cloudflare.com/website-terms/ and privacy: https://www.cloudflare.com/privacypolicy/. cloudflared is Apache-2.0 licensed.";
#[derive(Serialize, Deserialize)]
struct Receipt {
    version: String,
    asset: String,
    upstream_sha256: String,
    executable_sha256: String,
}
#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
    size: u64,
}
fn directory() -> Result<PathBuf> {
    Ok(ProjectDirs::from("dev", "portside", "portside")
        .context("Cannot locate user data directory")?
        .data_local_dir()
        .join("tools"))
}
fn executable_name() -> &'static str {
    if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    }
}
#[cfg(test)]
fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn file_hash(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    Ok(format!("{:x}", digest.finalize()))
}
pub fn find() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .filter(|p| p.is_absolute())
            .map(|p| p.join(executable_name()))
            .find(|p| p.is_file())
    }) {
        version(&path)?;
        return Ok(path);
    }
    let directory = directory()?;
    let executable = directory.join(executable_name());
    if executable.is_file() {
        let receipt: Receipt = serde_json::from_slice(
            &fs::read(directory.join("receipt.json"))
                .context("Managed cloudflared has no verification receipt; reinstall it")?,
        )?;
        ensure!(
            file_hash(&executable)? == receipt.executable_sha256,
            "Managed cloudflared failed integrity verification; reinstall it"
        );
        version(&executable)?;
        return Ok(executable);
    }
    bail!(
        "cloudflared is missing. Portside can download and verify the official executable; use the installation offer or portside cloudflared install"
    )
}
pub fn version(path: &Path) -> Result<String> {
    let mut process = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = process.try_wait()? {
            ensure!(status.success(), "cloudflared --version failed");
            let mut output = String::new();
            process
                .stdout
                .take()
                .unwrap()
                .take(4096)
                .read_to_string(&mut output)?;
            ensure!(
                output.starts_with("cloudflared version "),
                "Executable did not identify itself as cloudflared"
            );
            return Ok(output.trim().into());
        }
        if Instant::now() >= deadline {
            let _ = process.kill();
            let _ = process.wait();
            bail!("cloudflared --version timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn asset_name(os: &str, arch: &str) -> Result<String> {
    let architecture = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        _ => bail!("No verified cloudflared download configured for architecture {arch}"),
    };
    match os {
        "linux" => Ok(format!("cloudflared-linux-{architecture}")),
        "windows" => Ok(format!("cloudflared-windows-{architecture}.exe")),
        "macos" if architecture != "386" => Ok(format!("cloudflared-darwin-{architecture}.tgz")),
        _ => bail!("No verified cloudflared download configured for {os}/{arch}"),
    }
}
fn client() -> Result<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .user_agent(concat!("Portside/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(180))
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() > 5 {
                return attempt.error("Too many redirects");
            }
            if url.scheme() == "https"
                && matches!(
                    url.host_str(),
                    Some(
                        "github.com"
                            | "api.github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                            | "raw.githubusercontent.com"
                    )
                )
            {
                attempt.follow()
            } else {
                attempt.error("Refusing non-official or insecure download redirect")
            }
        }))
        .build()?)
}
pub fn install(progress: impl Fn(&str)) -> Result<PathBuf> {
    progress("Checking official Cloudflare release metadata…");
    let directory = directory()?;
    fs::create_dir_all(&directory)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(directory.join("install.lock"))?;
    lock.try_lock()
        .context("Another Portside cloudflared installation is running")?;
    let client = client()?;
    let metadata = client
        .get(format!("{REPOSITORY}/releases/latest"))
        .send()?
        .error_for_status()?;
    let mut bytes = Vec::new();
    metadata.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 4 * 1024 * 1024, "Release metadata too large");
    let release: Release = serde_json::from_slice(&bytes)?;
    ensure!(
        !release.tag_name.is_empty()
            && release
                .tag_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'),
        "Unexpected release tag"
    );
    let name = asset_name(std::env::consts::OS, std::env::consts::ARCH)?;
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == name)
        .context("Official release has no executable for this platform")?;
    ensure!(
        asset.size > 0 && asset.size <= MAX_DOWNLOAD,
        "Official download exceeds supported size"
    );
    let expected = asset
        .digest
        .as_deref()
        .and_then(|s| s.strip_prefix("sha256:"))
        .context("Official release has no SHA-256 digest; refusing unverified installation")?;
    ensure!(
        expected.len() == 64 && expected.chars().all(|c| c.is_ascii_hexdigit()),
        "Invalid upstream digest"
    );
    let expected_url = format!(
        "https://github.com/cloudflare/cloudflared/releases/download/{}/{}",
        release.tag_name, name
    );
    ensure!(
        asset.browser_download_url == expected_url,
        "Unexpected release download URL"
    );
    progress("Downloading official cloudflared executable…");
    let response = client.get(&expected_url).send()?.error_for_status()?;
    let mut download = tempfile::NamedTempFile::new_in(&directory)?;
    let count = std::io::copy(&mut response.take(MAX_DOWNLOAD + 1), &mut download)?;
    ensure!(
        count == asset.size && count <= MAX_DOWNLOAD,
        "Download is truncated or exceeds expected size"
    );
    ensure!(
        file_hash(download.path())?.eq_ignore_ascii_case(expected),
        "SHA-256 mismatch; executable was not installed"
    );
    progress("SHA-256 verified. Installing in Portside's user directory…");
    let mut executable = tempfile::NamedTempFile::new_in(&directory)?;
    if name.ends_with(".tgz") {
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(fs::File::open(
            download.path(),
        )?));
        let mut found = false;
        for entry in archive.entries()? {
            let entry = entry?;
            if entry.path()?.as_ref() == Path::new("cloudflared") {
                ensure!(
                    entry.header().entry_type().is_file() && entry.size() <= MAX_DOWNLOAD,
                    "Invalid executable in archive"
                );
                ensure!(!found, "Duplicate executable in archive");
                std::io::copy(&mut entry.take(MAX_DOWNLOAD + 1), &mut executable)?;
                found = true;
            }
        }
        ensure!(found, "Official archive contains no cloudflared executable");
    } else {
        std::io::copy(&mut fs::File::open(download.path())?, &mut executable)?;
    }
    executable.flush()?;
    executable.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        executable
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    let receipt = Receipt {
        version: release.tag_name.clone(),
        asset: name,
        upstream_sha256: expected.into(),
        executable_sha256: file_hash(executable.path())?,
    };
    // Close the writable handle before executing on Unix (ETXTBSY) or Windows.
    let staged = executable.into_temp_path();
    let installed_version = version(&staged)?;
    ensure!(
        installed_version.contains(&release.tag_name),
        "Downloaded executable version differs from release metadata"
    );
    // Keep the upstream legal notices beside the separately downloaded binary.
    for filename in ["LICENSE", "NOTICE"] {
        if let Ok(response) = client
            .get(format!(
                "https://raw.githubusercontent.com/cloudflare/cloudflared/{}/{filename}",
                release.tag_name
            ))
            .send()
            .and_then(|r| r.error_for_status())
        {
            let mut bytes = Vec::new();
            response.take(1024 * 1024).read_to_end(&mut bytes)?;
            fs::write(directory.join(filename), bytes)?;
        } else if filename == "LICENSE" {
            bail!(
                "Upstream license retrieval failed; executable was not installed. Retry installation"
            );
        }
    }
    let target = directory.join(executable_name());
    staged.persist(&target).map_err(|e| e.error)?;
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    serde_json::to_writer_pretty(&mut file, &receipt)?;
    file.as_file().sync_all()?;
    file.persist(directory.join("receipt.json"))
        .map_err(|e| e.error)?;
    progress("Official cloudflared installed and verified.");
    Ok(target)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn platform_assets_and_hash() {
        assert_eq!(
            asset_name("windows", "x86_64").unwrap(),
            "cloudflared-windows-amd64.exe"
        );
        assert_eq!(
            asset_name("macos", "aarch64").unwrap(),
            "cloudflared-darwin-arm64.tgz"
        );
        assert!(asset_name("linux", "mips").is_err());
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
