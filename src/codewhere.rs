//! Optional native client for the public Codewhere Portside v1 protocol.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PROTOCOL: &str = "codewhere-portside-v1";
// Enable only in an owner-authorized release after real deployment/Clerk acceptance.
const PRODUCTION_ACCEPTED: bool = false;
const ORIGIN: &str = "https://codewhere.dev";
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalState {
    #[serde(default)]
    development_origin: Option<String>,
    #[serde(default)]
    session: Option<Pointer>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Pointer {
    account: String,
    session: String,
}
#[derive(Clone, Serialize, Deserialize)]
struct Credentials {
    origin: String,
    account: String,
    session: String,
    access: String,
    refresh: String,
    access_expires: u64,
    session_expires: u64,
    #[serde(default)]
    refresh_in_flight: bool,
}
#[derive(Clone)]
pub struct Client {
    origin: String,
    http: reqwest::blocking::Client,
    memory: Option<Arc<Mutex<Option<Credentials>>>>,
    gate: Arc<Mutex<()>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub account: Account,
    pub session: SessionInfo,
    pub capabilities: Capabilities,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub label: String,
    pub expires_at: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capabilities {
    protocol: String,
    capability_version: u32,
    pub device_authorization: bool,
    pub redirect: bool,
    pub direct: bool,
    pub active_slug_limit: u32,
    pub share_lifetime: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    pub id: String,
    pub slug: String,
    pub method: String,
    pub url: String,
    pub destination: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub status: String,
}
#[derive(Clone)]
pub struct DeviceNotice {
    pub code: String,
    pub url: String,
    pub expires_in: u64,
}
#[derive(Deserialize)]
struct DeviceGrant {
    device_credential: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: u64,
}
#[derive(Deserialize)]
struct Tokens {
    token_type: String,
    access_token: String,
    refresh_token: String,
    expires_in: u64,
    refresh_expires_at: u64,
    session_id: String,
    scope: String,
}
struct Reply {
    status: u16,
    value: Value,
    retry_after: u64,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn state_path() -> Result<PathBuf> {
    Ok(crate::config::path()?.with_file_name("codewhere-state.json"))
}
fn load_state() -> Result<LocalState> {
    match fs::read(state_path()?) {
        Ok(v) => serde_json::from_slice(&v)
            .context("Invalid optional Codewhere state; independent sharing is unaffected"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LocalState::default()),
        Err(e) => Err(e.into()),
    }
}
fn save_state(state: &LocalState) -> Result<()> {
    let path = state_path()?;
    fs::create_dir_all(path.parent().unwrap())?;
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer_pretty(&mut temp, state)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}
fn file_lock() -> Result<fs::File> {
    let path = state_path()?;
    fs::create_dir_all(path.parent().unwrap())?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_extension("lock"))?;
    lock.try_lock()
        .context("Another Codewhere operation is in progress; retry when it finishes")?;
    Ok(lock)
}
fn endpoint(origin: &str) -> Result<String> {
    let url = reqwest::Url::parse(origin).context("Invalid development account origin")?;
    ensure!(
        url.scheme() == "http"
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "Development origin must be a plain loopback HTTP origin without credentials, path, query or fragment"
    );
    ensure!(
        url.host_str()
            .and_then(|h| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback()),
        "Development account API must be on an explicit loopback IP inside the authorized environment"
    );
    Ok(url.origin().ascii_serialization())
}
fn token(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|s| {
        s.len() == 64
            && s.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    })
}
fn account_id(value: &str) -> bool {
    value.starts_with("user_")
        && value.len() <= 256
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}
fn id(value: &str) -> bool {
    value.len() == 32
        && value
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}
fn error_code(value: &Value) -> String {
    value["error"]
        .as_str()
        .filter(|s| s.len() <= 64 && s.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        .unwrap_or("unexpected_response")
        .into()
}
fn reply_error(reply: &Reply) -> anyhow::Error {
    anyhow::anyhow!(
        "Codewhere {} (HTTP {}{})",
        error_code(&reply.value),
        reply.status,
        if reply.retry_after > 0 {
            format!(", retry after {}s", reply.retry_after)
        } else {
            String::new()
        }
    )
}
fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|_| {
        anyhow::anyhow!("Malformed Codewhere v1 response; response data was not logged")
    })
}
fn success(reply: Reply) -> Result<Value> {
    if reply.status != 200 {
        return Err(reply_error(&reply));
    }
    Ok(reply.value)
}
fn entry(origin: &str, pointer: &Pointer) -> Result<keyring::Entry> {
    keyring::Entry::new("Portside.Codewhere",&format!("{origin}|{}|{}",pointer.account,pointer.session)).map_err(|_|anyhow::anyhow!("OS secure credential storage is unavailable; unlock/start the OS keyring or explicitly use an ephemeral Port Manager session"))
}
fn validate_key(key: &str) -> Result<()> {
    ensure!(
        (16..=64).contains(&key.len())
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
        "Request key must contain 16–64 ASCII letters, digits, _ or -"
    );
    Ok(())
}
pub fn request_key() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("Cannot generate request key"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub fn configure_development(origin: &str) -> Result<()> {
    let origin = endpoint(origin)?;
    let _lock = file_lock()?;
    let mut state = load_state()?;
    ensure!(
        state.session.is_none(),
        "Sign out before changing the account API origin"
    );
    state.development_origin = Some(origin);
    save_state(&state)
}
fn clear_persistent(origin: &str) -> Result<()> {
    let mut state = load_state()?;
    let deletion = (|| -> Result<()> {
        if let Some(pointer) = state.session.take() {
            match entry(origin, &pointer)?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => {}
                Err(_) => bail!("OS keyring deletion failed"),
            }
        }
        Ok(())
    })();
    state.session = None;
    save_state(&state)?;
    ensure!(
        deletion.is_ok(),
        "Disconnected locally, but OS keyring cleanup is unconfirmed; remove the Portside.Codewhere record manually"
    );
    Ok(())
}
pub fn sign_out_local() -> Result<String> {
    let _lock = file_lock()?;
    let state = load_state()?;
    let origin = match state.development_origin {
        Some(origin) => endpoint(&origin)?,
        None => ORIGIN.into(),
    };
    clear_persistent(&origin)?;
    Ok("Local credentials removed. No remote revocation was attempted; revoke the device from Codewhere when online. Express and redirect records are unchanged.".into())
}
pub fn configured_origin() -> Result<Option<String>> {
    Ok(load_state()?.development_origin)
}
pub fn stored_account() -> Result<Option<String>> {
    Ok(load_state()?.session.map(|s| s.account))
}
pub fn destination(value: &str) -> Result<String> {
    let raw = value
        .strip_prefix("https://")
        .context("Redirect destination must be an Express HTTPS origin")?;
    let host = raw.strip_suffix('/').unwrap_or(raw);
    let label = host
        .strip_suffix(".trycloudflare.com")
        .context("Redirect destination must be a trycloudflare.com origin")?;
    ensure!(
        !label.is_empty()
            && label.len() <= 63
            && label.split('-').all(|p| !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())),
        "Redirect destination must use one canonical lowercase DNS label, without credentials, ports, paths, query or fragment"
    );
    Ok(format!("https://{host}"))
}
impl Client {
    pub fn configured(ephemeral: bool) -> Result<Self> {
        let origin = match configured_origin()? {
            Some(origin) => endpoint(&origin)?,
            None => {
                ensure!(
                    PRODUCTION_ACCEPTED,
                    "Codewhere production integration is not commissioned. Express/custom sharing remain available. Configure an authorized loopback development API to test accounts."
                );
                ORIGIN.into()
            }
        };
        Self::new(origin, ephemeral)
    }
    fn new(origin: String, ephemeral: bool) -> Result<Self> {
        Ok(Self {
            origin,
            http: reqwest::blocking::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .connect_timeout(Duration::from_secs(3))
                .user_agent(concat!("Portside/", env!("CARGO_PKG_VERSION")))
                .build()?,
            memory: ephemeral.then(|| Arc::new(Mutex::new(None))),
            gate: Arc::new(Mutex::new(())),
        })
    }
    pub fn has_session(&self) -> Result<bool> {
        let _gate = self.gate.lock().unwrap();
        let _lock = self.lock()?;
        Ok(self.read()?.is_some())
    }
    pub fn development(&self) -> bool {
        self.origin != ORIGIN
    }
    pub fn ephemeral(&self) -> bool {
        self.memory.is_some()
    }
    fn lock(&self) -> Result<Option<fs::File>> {
        if self.memory.is_some() {
            Ok(None)
        } else {
            let lock = file_lock()?;
            let current = load_state()?;
            ensure!(
                current.development_origin.as_deref().unwrap_or(ORIGIN) == self.origin,
                "Account API origin changed; reopen account controls"
            );
            Ok(Some(lock))
        }
    }
    fn read(&self) -> Result<Option<Credentials>> {
        if let Some(memory) = &self.memory {
            return Ok(memory.lock().unwrap().clone());
        }
        let Some(pointer) = load_state()?.session else {
            return Ok(None);
        };
        let value=entry(&self.origin,&pointer)?.get_password().map_err(|_|anyhow::anyhow!("Stored account credentials cannot be read from the OS keyring; no plaintext fallback is used"))?;
        let credentials: Credentials = serde_json::from_str(&value)
            .map_err(|_| anyhow::anyhow!("Invalid secure account record; reconnect"))?;
        ensure!(
            credentials.origin == self.origin
                && credentials.account == pointer.account
                && credentials.session == pointer.session,
            "Secure account identity does not match its pinned origin/session"
        );
        Ok(Some(credentials))
    }
    fn write(&self, credentials: &Credentials) -> Result<()> {
        if let Some(memory) = &self.memory {
            *memory.lock().unwrap() = Some(credentials.clone());
            return Ok(());
        }
        let pointer = Pointer {
            account: credentials.account.clone(),
            session: credentials.session.clone(),
        };
        let mut state = load_state()?;
        let record = entry(&self.origin, &pointer)?;
        record.set_password(&serde_json::to_string(credentials)?).map_err(|_|anyhow::anyhow!("OS keyring could not atomically save account credentials; reconnect after unlocking it"))?;
        if state
            .session
            .as_ref()
            .is_some_and(|p| p.account == pointer.account && p.session == pointer.session)
        {
            return Ok(());
        }
        state.session = Some(pointer);
        if let Err(error) = save_state(&state) {
            if record.delete_credential().is_err() {
                bail!(
                    "Session metadata could not be saved and OS keyring cleanup is unconfirmed; revoke this device from Codewhere"
                );
            }
            return Err(error.context("Account session metadata could not be saved; the new OS credential record was removed"));
        }
        Ok(())
    }
    fn clear(&self) -> Result<()> {
        if let Some(memory) = &self.memory {
            *memory.lock().unwrap() = None;
            return Ok(());
        }
        clear_persistent(&self.origin)
    }
    fn storage_probe(&self) -> Result<()> {
        if self.memory.is_some() {
            return Ok(());
        }
        let entry = entry(
            &self.origin,
            &Pointer {
                account: "storage-probe".into(),
                session: request_key()?,
            },
        )?;
        entry.set_password("Portside secure-storage availability probe").map_err(|_|anyhow::anyhow!("OS secure credential storage is unavailable. Start/unlock the OS keyring, or explicitly choose an ephemeral session in Port Manager. No authorization attempt was started."))?;
        entry.delete_credential().map_err(|_|anyhow::anyhow!("OS secure storage probe could not be removed; resolve keyring access before signing in"))?;
        Ok(())
    }
    fn post(&self, payload: &Value, bearer: Option<&str>) -> Result<Reply> {
        let bytes = serde_json::to_vec(payload)?;
        ensure!(
            bytes.len() <= 8192,
            "Codewhere request exceeds v1 size limit"
        );
        let mut request = self
            .http
            .post(format!("{}/portside/v1", self.origin))
            .header("content-type", "application/json")
            .body(bytes);
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        let response=request.send().map_err(|_|anyhow::anyhow!("Codewhere API unavailable or response uncertain; no credentials were forwarded to another origin"))?;
        let status = response.status().as_u16();
        let header_retry = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let mut body = vec![];
        response
            .take(1024 * 1024 + 1)
            .read_to_end(&mut body)
            .map_err(|_| {
                anyhow::anyhow!(
                    "Codewhere response was interrupted; operation outcome is uncertain"
                )
            })?;
        ensure!(
            body.len() <= 1024 * 1024,
            "Codewhere response exceeds the client safety limit"
        );
        let value: Value = serde_json::from_slice(&body)
            .map_err(|_| anyhow::anyhow!("Codewhere returned an invalid v1 response"))?;
        ensure!(
            value.is_object(),
            "Codewhere returned a non-object v1 response"
        );
        let retry_after = header_retry.max(value["retry_after"].as_u64().unwrap_or(0));
        Ok(Reply {
            status,
            value,
            retry_after,
        })
    }
    pub fn capabilities(&self) -> Result<Capabilities> {
        let caps: Capabilities = decode(success(
            self.post(&json!({"action":"capabilities"}), None)?,
        )?)?;
        caps.validate()?;
        Ok(caps)
    }
    pub fn connect(
        &self,
        label: &str,
        running: &AtomicBool,
        mut notice: impl FnMut(DeviceNotice),
    ) -> Result<Profile> {
        let _gate = self.gate.lock().unwrap();
        let _lock = self.lock()?;
        ensure!(
            self.read()?.is_none(),
            "An account session is already stored; check status or sign out first"
        );
        ensure!(
            !label.is_empty()
                && label.chars().count() <= 60
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-')),
            "Device label must contain 1–60 letters, digits, spaces, period, _ or -"
        );
        self.storage_probe()?;
        ensure!(running.load(Ordering::Relaxed), "Authorization cancelled");
        ensure!(
            self.capabilities()?.device_authorization,
            "Device authorization is unavailable on this installation"
        );
        ensure!(running.load(Ordering::Relaxed), "Authorization cancelled");
        let grant: DeviceGrant = decode(success(
            self.post(&json!({"action":"device.start","label":label}), None)?,
        )?)?;
        ensure!(
            token(&grant.device_credential, "psd_")
                && grant.user_code.len() == 6
                && grant
                    .user_code
                    .chars()
                    .all(|c| "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(c))
                && (1..=600).contains(&grant.expires_in)
                && (1..=60).contains(&grant.interval),
            "Invalid device authorization response"
        );
        ensure!(
            grant.verification_uri == format!("{}/portside/verify", self.origin),
            "Verification page differs from the pinned account origin; it was not opened"
        );
        notice(DeviceNotice {
            code: grant.user_code,
            url: grant.verification_uri,
            expires_in: grant.expires_in,
        });
        let deadline = Instant::now() + Duration::from_secs(grant.expires_in);
        let mut interval = grant.interval;
        let result = (|| -> Result<Profile> {
            loop {
                ensure!(running.load(Ordering::Relaxed), "Authorization cancelled");
                ensure!(
                    Instant::now() < deadline,
                    "Device authorization expired; start a new attempt"
                );
                let reply=self.post(&json!({"action":"device.poll","device_credential":grant.device_credential}),None).context("Authorization exchange uncertain; start a new browser-approved attempt, do not replay this grant")?;
                if reply.status == 200 {
                    let tokens: Tokens = decode(reply.value)?;
                    let revoke_token = tokens.access_token.clone();
                    let completed = (|| -> Result<Profile> {
                        tokens.validate()?;
                        let profile = self.profile_with(&tokens.access_token)?;
                        ensure!(
                            profile.session.id == tokens.session_id
                                && profile.session.expires_at == tokens.refresh_expires_at,
                            "Token and account session do not match"
                        );
                        let credentials = Credentials {
                            origin: self.origin.clone(),
                            account: profile.account.id.clone(),
                            session: tokens.session_id,
                            access: tokens.access_token,
                            refresh: tokens.refresh_token,
                            access_expires: now() + tokens.expires_in,
                            session_expires: tokens.refresh_expires_at,
                            refresh_in_flight: false,
                        };
                        if !running.load(Ordering::Relaxed) {
                            let _ = self.post(
                                &json!({"action":"session.revoke"}),
                                Some(&credentials.access),
                            );
                            bail!("Authorization cancelled");
                        }
                        if let Err(error) = self.write(&credentials) {
                            let _ = self.post(
                                &json!({"action":"session.revoke"}),
                                Some(&credentials.access),
                            );
                            let _ = self.clear();
                            return Err(error);
                        }
                        if !running.load(Ordering::Relaxed) {
                            let _ = self.clear();
                            bail!("Authorization cancelled");
                        }
                        Ok(profile)
                    })();
                    if completed.is_err() && token(&revoke_token, "psa_") {
                        let _ = self.post(&json!({"action":"session.revoke"}), Some(&revoke_token));
                    }
                    return completed;
                }
                let code = error_code(&reply.value);
                if !((reply.status == 428 && code == "authorization_pending")
                    || (reply.status == 429
                        && matches!(code.as_str(), "slow_down" | "rate_limited")))
                {
                    return Err(reply_error(&reply));
                }
                interval = interval.max(reply.retry_after.max(1));
                let next = (Instant::now() + Duration::from_secs(interval.min(600))).min(deadline);
                while Instant::now() < next {
                    ensure!(running.load(Ordering::Relaxed), "Authorization cancelled");
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        })();
        if result.is_err() {
            let _ = self.post(
                &json!({"action":"device.cancel","device_credential":grant.device_credential}),
                None,
            );
        }
        result
    }
    fn profile_with(&self, access: &str) -> Result<Profile> {
        let profile: Profile = decode(success(
            self.post(&json!({"action":"profile"}), Some(access))?,
        )?)?;
        profile.capabilities.validate()?;
        ensure!(
            account_id(&profile.account.id) && id(&profile.session.id),
            "Invalid account/session profile"
        );
        Ok(profile)
    }
    fn refresh(&self, credentials: &mut Credentials) -> Result<()> {
        ensure!(
            !credentials.refresh_in_flight,
            "A token rotation was interrupted; reconnect with browser approval"
        );
        ensure!(
            credentials.session_expires > now(),
            "Account session expired; sign out locally and reconnect"
        );
        credentials.refresh_in_flight = true;
        self.write(credentials)?;
        let result = (|| -> Result<()> {
            let tokens: Tokens = decode(success(self.post(
                &json!({"action":"session.refresh"}),
                Some(&credentials.refresh),
            )?)?)?;
            tokens.validate()?;
            ensure!(
                tokens.session_id == credentials.session
                    && tokens.refresh_expires_at <= credentials.session_expires,
                "Refresh changed the session or extended its absolute lifetime"
            );
            credentials.access = tokens.access_token;
            credentials.refresh = tokens.refresh_token;
            credentials.access_expires = now() + tokens.expires_in;
            credentials.session_expires = tokens.refresh_expires_at;
            credentials.refresh_in_flight = false;
            self.write(credentials)
        })();
        if result.is_err() {
            credentials.refresh_in_flight = true;
            let _ = self.write(credentials);
            bail!(
                "Token refresh failed or its result is uncertain. Do not replay the old refresh token; sign out locally and reconnect, or revoke the device from Codewhere."
            );
        }
        Ok(())
    }
    fn authenticated(&self, payload: Value) -> Result<Value> {
        let _gate = self.gate.lock().unwrap();
        let _lock = self.lock()?;
        let mut credentials = self.read()?.context(
            "Not connected. Connect a Codewhere account only if you want account features.",
        )?;
        ensure!(
            !credentials.refresh_in_flight,
            "A token rotation was interrupted; reconnect with browser approval"
        );
        let mut refreshed = false;
        if credentials.access_expires <= now() + 30 {
            self.refresh(&mut credentials)?;
            refreshed = true;
        }
        let mut reply = self.post(&payload, Some(&credentials.access))?;
        if reply.status == 401 && error_code(&reply.value) == "invalid_token" && !refreshed {
            self.refresh(&mut credentials)?;
            reply = self.post(&payload, Some(&credentials.access))?;
        }
        let value = success(reply)?;
        if payload["action"] == "profile" {
            ensure!(
                value["account"]["id"] == credentials.account
                    && value["session"]["id"] == credentials.session
                    && value["session"]["expires_at"]
                        .as_u64()
                        .is_some_and(|n| n <= credentials.session_expires),
                "Account profile changed its authenticated identity or absolute lifetime"
            );
        }
        Ok(value)
    }
    pub fn profile(&self) -> Result<Profile> {
        let profile: Profile = decode(self.authenticated(json!({"action":"profile"}))?)?;
        profile.capabilities.validate()?;
        ensure!(
            id(&profile.session.id) && account_id(&profile.account.id),
            "Invalid profile response"
        );
        Ok(profile)
    }
    pub fn logout(&self) -> Result<String> {
        let _gate = self.gate.lock().unwrap();
        let _lock = self.lock()?;
        let remote = (|| -> Result<()> {
            if let Some(mut credentials) = self.read()? {
                ensure!(
                    !credentials.refresh_in_flight,
                    "Interrupted rotation; remote revocation cannot be confirmed with the old access token"
                );
                if credentials.access_expires <= now() && !credentials.refresh_in_flight {
                    self.refresh(&mut credentials)?;
                }
                let reply = self.post(
                    &json!({"action":"session.revoke"}),
                    Some(&credentials.access),
                )?;
                if reply.status != 200 {
                    return Err(reply_error(&reply));
                }
                ensure!(
                    reply.value["revoked"] == true,
                    "Remote revocation was not confirmed"
                );
            }
            Ok(())
        })();
        self.clear()?;
        Ok(if remote.is_ok(){"Signed out; local credentials removed. Express and redirect records are unchanged."}else{"Local credentials removed. Remote revocation could not be confirmed; revoke this device from Codewhere when online. Express and redirect records are unchanged."}.into())
    }
    pub fn shares(&self) -> Result<Vec<Share>> {
        #[derive(Deserialize)]
        struct List {
            shares: Vec<Share>,
        }
        let list: List = decode(self.authenticated(json!({"action":"shares.list"}))?)?;
        for share in &list.shares {
            share.validate()?;
        }
        Ok(list.shares)
    }
    fn share(&self, payload: Value) -> Result<Share> {
        #[derive(Deserialize)]
        struct Wrapper {
            share: Share,
        }
        let share: Wrapper = decode(self.authenticated(payload)?)?;
        share.share.validate()?;
        Ok(share.share)
    }
    pub fn get(&self, id: &str) -> Result<Share> {
        ensure!(self::id(id), "Invalid share ID");
        self.share(json!({"action":"shares.get","id":id}))
    }
    pub fn create(&self, slug: &str, url: &str, key: &str) -> Result<Share> {
        validate_key(key)?;
        validate_slug(slug)?;
        self.share(json!({"action":"shares.create","method":"redirect","slug":slug,"destination":destination(url)?,"key":key}))
    }
    pub fn update(&self, id: &str, url: &str) -> Result<Share> {
        ensure!(self::id(id), "Invalid share ID");
        self.share(json!({"action":"shares.update","id":id,"destination":destination(url)?}))
    }
    pub fn extend(&self, id: &str, key: &str) -> Result<Share> {
        ensure!(self::id(id), "Invalid share ID");
        validate_key(key)?;
        self.share(json!({"action":"shares.extend","id":id,"key":key}))
    }
    pub fn revoke(&self, id: &str) -> Result<Share> {
        ensure!(self::id(id), "Invalid share ID");
        self.share(json!({"action":"shares.revoke","id":id}))
    }
}
fn validate_slug(slug: &str) -> Result<()> {
    ensure!(
        (3..=48).contains(&slug.len())
            && slug
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && slug.starts_with(|c: char| c.is_ascii_alphanumeric())
            && slug.ends_with(|c: char| c.is_ascii_alphanumeric()),
        "Slug must be 3–48 lowercase ASCII letters/digits/hyphens, beginning and ending with a letter or digit"
    );
    Ok(())
}
impl Capabilities {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.protocol == PROTOCOL && self.capability_version == 1,
            "Unsupported Codewhere Portside protocol"
        );
        Ok(())
    }
}
impl Tokens {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.token_type == "Bearer"
                && token(&self.access_token, "psa_")
                && token(&self.refresh_token, "psr_")
                && id(&self.session_id)
                && (1..=900).contains(&self.expires_in)
                && self.refresh_expires_at > now()
                && self.refresh_expires_at <= now() + 2592000
                && self
                    .scope
                    .split_whitespace()
                    .collect::<std::collections::BTreeSet<_>>()
                    == std::collections::BTreeSet::from(["profile:read", "shares:manage"]),
            "Invalid scoped token response"
        );
        Ok(())
    }
}
impl Share {
    fn validate(&self) -> Result<()> {
        ensure!(
            id(&self.id)
                && self.method == "redirect"
                && ["active", "expired", "revoked"].contains(&self.status.as_str()),
            "Invalid Redirect record"
        );
        validate_slug(&self.slug)?;
        ensure!(
            self.url == format!("https://portside.codewhere.dev/{}", self.slug),
            "Redirect URL differs from the pinned serving origin"
        );
        destination(&self.destination)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };
    fn capabilities() -> Value {
        json!({"protocol":PROTOCOL,"capability_version":1,"device_authorization":true,"redirect":true,"direct":false,"active_slug_limit":10,"share_lifetime":259200})
    }
    fn tokens() -> Value {
        json!({"token_type":"Bearer","access_token":format!("psa_{}","a".repeat(64)),"refresh_token":format!("psr_{}","b".repeat(64)),"expires_in":900,"refresh_expires_at":now()+3600,"session_id":"c".repeat(32),"scope":"profile:read shares:manage"})
    }
    fn profile(expiry: u64) -> Value {
        json!({"account":{"id":"user_ClientFixture"},"session":{"id":"c".repeat(32),"label":"Native fixture","expires_at":expiry},"capabilities":capabilities()})
    }
    fn credentials(origin: &str) -> Credentials {
        Credentials {
            origin: origin.into(),
            account: "user_ClientFixture".into(),
            session: "c".repeat(32),
            access: format!("psa_{}", "a".repeat(64)),
            refresh: format!("psr_{}", "b".repeat(64)),
            access_expires: now() + 900,
            session_expires: now() + 3600,
            refresh_in_flight: false,
        }
    }
    struct Step {
        action: &'static str,
        status: u16,
        value: Value,
        retry: u64,
        disconnect: bool,
    }
    fn step(action: &'static str, value: Value) -> Step {
        Step {
            action,
            status: 200,
            value,
            retry: 0,
            disconnect: false,
        }
    }
    struct Fixture {
        origin: String,
        thread: thread::JoinHandle<Vec<(Value, Option<String>, Instant)>>,
    }
    impl Fixture {
        fn new(make: impl FnOnce(&str) -> Vec<Step>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let steps = make(&origin);
            let thread = thread::spawn(move || {
                let mut requests = vec![];
                for step in steps {
                    loop {
                        let (mut stream, _) = listener.accept().unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line.is_empty() || line.starts_with("HEAD ") {
                            let _=stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            continue;
                        }
                        assert!(line.starts_with("POST /portside/v1 "));
                        let mut length = 0;
                        let mut auth = None;
                        loop {
                            line.clear();
                            reader.read_line(&mut line).unwrap();
                            if line == "\r\n" {
                                break;
                            }
                            let (name, value) = line.split_once(':').unwrap();
                            assert!(!name.eq_ignore_ascii_case("origin"));
                            if name.eq_ignore_ascii_case("content-length") {
                                length = value.trim().parse().unwrap();
                            }
                            if name.eq_ignore_ascii_case("authorization") {
                                auth = Some(value.trim().to_string());
                            }
                        }
                        let mut body = vec![0; length];
                        reader.read_exact(&mut body).unwrap();
                        let value: Value = serde_json::from_slice(&body).unwrap();
                        assert_eq!(value["action"], step.action);
                        requests.push((value, auth, Instant::now()));
                        if step.disconnect {
                            break;
                        }
                        let body = serde_json::to_vec(&step.value).unwrap();
                        let retry = if step.retry > 0 {
                            format!("Retry-After: {}\r\n", step.retry)
                        } else {
                            String::new()
                        };
                        write!(stream,"HTTP/1.1 {} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n",step.status,body.len(),retry).unwrap();
                        stream.write_all(&body).unwrap();
                        break;
                    }
                }
                requests
            });
            Self { origin, thread }
        }
        fn client(&self) -> Client {
            Client::new(self.origin.clone(), true).unwrap()
        }
    }
    #[test]
    fn validates_development_origin_and_redirect_destination() {
        for origin in [
            "https://evil.example",
            "http://localhost:8000",
            "http://127.0.0.1:80/other",
            "http://user@127.0.0.1",
            "http://192.168.1.2:80",
        ] {
            assert!(endpoint(origin).is_err());
        }
        assert_eq!(
            endpoint("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(endpoint("http://[::1]:8080").is_ok());
        for url in [
            "https://x.trycloudflare.com.evil.example",
            "https://x.y.trycloudflare.com",
            "https://x.trycloudflare.com:443",
            "https://u@x.trycloudflare.com",
            "https://x.trycloudflare.com/path",
            "http://x.trycloudflare.com",
            "https://X.trycloudflare.com",
            "https://x--y.trycloudflare.com",
        ] {
            assert!(destination(url).is_err(), "{url}");
        }
        assert_eq!(
            destination("https://example-test.trycloudflare.com/").unwrap(),
            "https://example-test.trycloudflare.com"
        );
    }
    #[test]
    fn six_character_login_and_signout_never_put_tokens_in_approval_url() {
        let fixture = Fixture::new(|origin| {
            let tokens = tokens();
            let expiry = tokens["refresh_expires_at"].as_u64().unwrap();
            vec![
                step("capabilities", capabilities()),
                step(
                    "device.start",
                    json!({"device_credential":format!("psd_{}","d".repeat(64)),"user_code":"ABC234","verification_uri":format!("{origin}/portside/verify"),"expires_in":600,"interval":5}),
                ),
                step("device.poll", tokens),
                step("profile", profile(expiry)),
                step("session.revoke", json!({"revoked":true})),
            ]
        });
        let client = fixture.client();
        let running = AtomicBool::new(true);
        let profile = client
            .connect("Native fixture", &running, |notice| {
                assert_eq!(notice.code, "ABC234");
                assert_eq!(notice.url, format!("{}/portside/verify", fixture.origin));
                assert!(!notice.url.contains('?'));
            })
            .unwrap();
        assert_eq!(profile.account.id, "user_ClientFixture");
        assert!(client.has_session().unwrap());
        client.logout().unwrap();
        assert!(!client.has_session().unwrap());
        let requests = fixture.thread.join().unwrap();
        assert!(requests[..3].iter().all(|r| r.1.is_none()));
        assert!(requests[3].1.as_ref().unwrap().starts_with("Bearer psa_"));
    }
    #[test]
    fn foreign_verification_page_is_never_opened() {
        let fixture = Fixture::new(|_| {
            vec![
                step("capabilities", capabilities()),
                step(
                    "device.start",
                    json!({"device_credential":format!("psd_{}","d".repeat(64)),"user_code":"ABC234","verification_uri":"https://foreign.example/portside/verify","expires_in":600,"interval":5}),
                ),
            ]
        });
        let client = fixture.client();
        let mut notice = false;
        assert!(
            client
                .connect("fixture", &AtomicBool::new(true), |_| notice = true)
                .is_err()
        );
        assert!(!notice);
        assert!(!client.has_session().unwrap());
        fixture.thread.join().unwrap();
    }
    #[test]
    fn interrupted_rotation_signout_does_not_claim_remote_revocation() {
        let client = Client::new("http://127.0.0.1:1".into(), true).unwrap();
        let mut record = credentials(&client.origin);
        record.refresh_in_flight = true;
        client.write(&record).unwrap();
        assert!(
            client
                .logout()
                .unwrap()
                .contains("Remote revocation could not be confirmed")
        );
        assert!(!client.has_session().unwrap());
    }
    #[test]
    fn cancelled_authorization_cancels_grant_without_polling_or_storing() {
        let fixture = Fixture::new(|origin| {
            vec![
                step("capabilities", capabilities()),
                step(
                    "device.start",
                    json!({"device_credential":format!("psd_{}","d".repeat(64)),"user_code":"ABC234","verification_uri":format!("{origin}/portside/verify"),"expires_in":600,"interval":5}),
                ),
                step("device.cancel", json!({"cancelled":true})),
            ]
        });
        let client = fixture.client();
        let running = AtomicBool::new(true);
        assert!(
            client
                .connect("fixture", &running, |_| running
                    .store(false, Ordering::Relaxed))
                .is_err()
        );
        assert!(!client.has_session().unwrap());
        assert_eq!(fixture.thread.join().unwrap().len(), 3);
    }
    #[test]
    fn honors_polling_retry_after_instead_of_busy_looping() {
        let fixture = Fixture::new(|origin| {
            let tokens = tokens();
            let expiry = tokens["refresh_expires_at"].as_u64().unwrap();
            let mut slow = step("device.poll", json!({"error":"slow_down","retry_after":1}));
            slow.status = 429;
            slow.retry = 2;
            vec![
                step("capabilities", capabilities()),
                step(
                    "device.start",
                    json!({"device_credential":format!("psd_{}","d".repeat(64)),"user_code":"ABC234","verification_uri":format!("{origin}/portside/verify"),"expires_in":10,"interval":1}),
                ),
                slow,
                step("device.poll", tokens),
                step("profile", profile(expiry)),
            ]
        });
        fixture
            .client()
            .connect("fixture", &AtomicBool::new(true), |_| {})
            .unwrap();
        let requests = fixture.thread.join().unwrap();
        assert!(requests[3].2.duration_since(requests[2].2) >= Duration::from_secs(2));
    }
    #[test]
    fn uncertain_refresh_is_marked_and_cannot_be_replayed() {
        let fixture = Fixture::new(|_| {
            vec![Step {
                action: "session.refresh",
                status: 200,
                value: json!({}),
                retry: 0,
                disconnect: true,
            }]
        });
        let client = fixture.client();
        let mut record = credentials(&fixture.origin);
        record.access_expires = 0;
        client.write(&record).unwrap();
        assert!(
            client
                .profile()
                .unwrap_err()
                .to_string()
                .contains("Do not replay")
        );
        assert!(client.read().unwrap().unwrap().refresh_in_flight);
        assert!(
            client
                .profile()
                .unwrap_err()
                .to_string()
                .contains("interrupted")
        );
        let requests = fixture.thread.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].1.as_ref().unwrap().starts_with("Bearer psr_"));
    }
    #[test]
    fn refresh_rotates_pair_and_preserves_absolute_expiry() {
        let fixture = Fixture::new(|_| {
            let mut tokens = tokens();
            tokens["access_token"] = json!(format!("psa_{}", "e".repeat(64)));
            let expiry = tokens["refresh_expires_at"].as_u64().unwrap();
            vec![
                step("session.refresh", tokens),
                step("profile", profile(expiry)),
            ]
        });
        let client = fixture.client();
        let mut record = credentials(&fixture.origin);
        record.access_expires = 0;
        client.write(&record).unwrap();
        client.profile().unwrap();
        let stored = client.read().unwrap().unwrap();
        assert!(!stored.refresh_in_flight);
        assert!(stored.access.ends_with(&"e".repeat(64)));
        assert!(stored.session_expires <= record.session_expires);
        fixture.thread.join().unwrap();
    }
    #[test]
    fn schema_errors_do_not_echo_secret_values() {
        let marker = format!("psa_{}", "f".repeat(64));
        let error = decode::<Profile>(json!({"account":marker}))
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains(&marker));
    }
    #[test]
    #[ignore = "requires an authorized loopback Codewhere protocol fixture"]
    fn native_contract_fixture() {
        let origin =
            endpoint(&std::env::var("PORTSIDE_ACCOUNT_FIXTURE_ORIGIN").expect("fixture origin"))
                .unwrap();
        let control = endpoint(
            &std::env::var("PORTSIDE_ACCOUNT_APPROVAL_ORIGIN").expect("approval controller origin"),
        )
        .unwrap();
        let client = Client::new(origin, true).unwrap();
        let profile = client
            .connect(
                "Portside native fixture",
                &AtomicBool::new(true),
                |notice| {
                    let reply = reqwest::blocking::Client::builder()
                        .no_proxy()
                        .redirect(reqwest::redirect::Policy::none())
                        .build()
                        .unwrap()
                        .post(format!("{control}/approve"))
                        .json(&json!({"code":notice.code}))
                        .send()
                        .unwrap();
                    assert!(
                        reply.status().is_success(),
                        "Clerk test-fixture approval failed"
                    );
                },
            )
            .unwrap();
        assert_eq!(profile.account.id, "user_PortsideClientFixture");
        let key = request_key().unwrap();
        let created = client
            .create(
                "native-client-fixture",
                "https://native-fixture.trycloudflare.com",
                &key,
            )
            .unwrap();
        assert_eq!(
            client
                .create(
                    "native-client-fixture",
                    "https://native-fixture.trycloudflare.com",
                    &key
                )
                .unwrap()
                .id,
            created.id
        );
        let updated = client
            .update(&created.id, "https://updated-fixture.trycloudflare.com")
            .unwrap();
        assert_eq!(updated.expires_at, created.expires_at);
        let key = request_key().unwrap();
        let extended = client.extend(&created.id, &key).unwrap();
        assert_eq!(
            client.extend(&created.id, &key).unwrap().expires_at,
            extended.expires_at
        );
        assert!(client.shares().unwrap().iter().any(|s| s.id == created.id));
        assert_eq!(
            client.get(&created.id).unwrap().destination,
            updated.destination
        );
        client
            .memory
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .access_expires = 0;
        assert_eq!(client.profile().unwrap().session.id, profile.session.id);
        assert_eq!(client.revoke(&created.id).unwrap().status, "revoked");
        assert_eq!(client.revoke(&created.id).unwrap().status, "revoked");
        client.logout().unwrap();
        assert!(!client.has_session().unwrap());
    }
}
