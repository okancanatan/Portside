use crate::{
    codewhere::{self, Client, DeviceNotice, Profile, Share},
    sharing::ShareStatus,
};
use crossterm::event::{KeyCode, KeyEvent};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    time::{SystemTime, UNIX_EPOCH},
};
#[derive(Clone)]
enum Operation {
    Create {
        service: String,
        slug: String,
        destination: String,
        key: String,
    },
    Extend {
        id: String,
        key: String,
    },
    Revoke {
        id: String,
    },
    Update {
        id: String,
        destination: String,
    },
}
enum Event {
    Notice(DeviceNotice),
    Connected(Result<(Profile, Option<Vec<Share>>), String>),
    Action(Operation, Result<Share, String>),
    SignedOut(Result<String, String>),
}
struct Draft {
    service: String,
    slug: String,
    existing: Option<String>,
}
#[derive(Default)]
pub struct Panel {
    client: Option<Client>,
    profile: Option<Profile>,
    shares: Vec<Share>,
    index: usize,
    notice: Option<DeviceNotice>,
    job: Option<Receiver<Event>>,
    cancel: Option<Arc<AtomicBool>>,
    draft: Option<Draft>,
    pending: Option<Operation>,
    links: BTreeMap<String, Share>,
    prefer_redirect: Option<String>,
    clipboard: Option<arboard::Clipboard>,
    pub message: String,
}
impl Drop for Panel {
    fn drop(&mut self) {
        if let Some(cancel) = &self.cancel {
            cancel.store(false, Ordering::Relaxed);
        }
    }
}
impl Panel {
    pub fn connected(&self) -> bool {
        self.profile.is_some()
    }
    pub fn label(&self) -> String {
        self.profile
            .as_ref()
            .map(|p| format!("Codewhere dev · {}", crate::clean(&p.account.id)))
            .unwrap_or_else(|| "Codewhere · optional".into())
    }
    pub fn link(&self, service: &str) -> Option<&Share> {
        self.links.get(service)
    }
    pub fn open_draft(&mut self, service: String) {
        if !self.connected() {
            self.message =
                "Press a to connect an optional account first; Express remains account-free".into();
            return;
        }
        let existing = self.links.get(&service).filter(|s| s.status == "active");
        self.draft = Some(Draft {
            service,
            slug: existing.map(|s| s.slug.clone()).unwrap_or_default(),
            existing: existing.map(|s| s.id.clone()),
        });
        self.message="Choose a personalized slug. Enter creates only a redirect; the browser will display Cloudflare afterward.".into();
    }
    pub fn take_preferred_service(&mut self) -> Option<String> {
        self.prefer_redirect.take()
    }
    pub fn poll(&mut self) -> bool {
        let Some(job) = &self.job else {
            return false;
        };
        let event = match job.try_recv() {
            Ok(event) => event,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.job = None;
                self.cancel = None;
                self.notice = None;
                self.message="Account worker interrupted; use the same pending request/key on retry. Express is unaffected.".into();
                return true;
            }
        };
        match event {
            Event::Notice(notice) => {
                self.notice = Some(notice);
                self.message="Approve the six-character code in the browser. o opens · c copies code · u copies URL · Esc cancels".into();
            }
            Event::Connected(result) => {
                self.job = None;
                self.cancel = None;
                self.notice = None;
                match result {
                    Ok((profile, shares)) => {
                        self.message = format!(
                            "Connected to {}{}",
                            crate::clean(&profile.account.id),
                            if self.client.as_ref().is_some_and(Client::ephemeral) {
                                " (explicit in-memory session; keep Port Manager open)"
                            } else {
                                "; credentials in OS secure storage"
                            }
                        );
                        self.profile = Some(profile);
                        if let Some(shares) = shares {
                            self.shares = shares;
                        } else {
                            self.message
                                .push_str(". Share list unavailable; press r to retry.");
                        }
                    }
                    Err(error) => {
                        self.profile = None;
                        self.message = error;
                    }
                }
            }
            Event::SignedOut(result) => {
                self.job = None;
                self.profile = None;
                self.notice = None;
                self.shares.clear();
                self.links.clear();
                self.pending = None;
                self.message = result.unwrap_or_else(|e| e);
            }
            Event::Action(operation, result) => {
                self.job = None;
                match result {
                    Ok(share) => {
                        if let Operation::Create { service, .. } = &operation {
                            self.links.insert(service.clone(), share.clone());
                            self.prefer_redirect = Some(service.clone());
                        }
                        for linked in self.links.values_mut() {
                            if linked.id == share.id {
                                *linked = share.clone();
                            }
                        }
                        if let Some(existing) = self.shares.iter_mut().find(|s| s.id == share.id) {
                            *existing = share.clone();
                        } else {
                            self.shares.push(share.clone());
                        }
                        self.index = self
                            .shares
                            .iter()
                            .position(|s| s.id == share.id)
                            .unwrap_or(0);
                        let verb = match operation {
                            Operation::Create { .. } => "created",
                            Operation::Extend { .. } => "extended",
                            Operation::Revoke { .. } => "revoked",
                            Operation::Update { .. } => "updated",
                        };
                        self.message = format!(
                            "Codewhere {verb}: {} · {}. Development record only; public deployment unverified. Express is unchanged.",
                            share.url, share.status
                        );
                        self.pending = None;
                        self.draft = None;
                    }
                    Err(error) => {
                        self.message = format!(
                            "{error}. t retries the same operation/key; c discards local retry state. Check account shares after an uncertain result."
                        );
                        self.pending = Some(operation);
                    }
                }
            }
        }
        true
    }
    fn connect(&mut self, ephemeral: bool) {
        let client =
            if let Some(client) = self.client.as_ref().filter(|c| c.ephemeral() == ephemeral) {
                client.clone()
            } else {
                match Client::configured(ephemeral) {
                    Ok(c) => c,
                    Err(e) => {
                        self.message = format!("{e:#}");
                        return;
                    }
                }
            };
        self.client = Some(client.clone());
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(true));
        self.cancel = Some(cancel.clone());
        self.job = Some(rx);
        self.message = "Checking optional account session…".into();
        std::thread::spawn(move || {
            let result = (|| -> anyhow::Result<_> {
                let profile = if client.has_session()? {
                    client.profile()?
                } else {
                    client.connect("Portside terminal", &cancel, |notice| {
                        let _ = tx.send(Event::Notice(notice));
                    })?
                };
                let shares = client.shares().ok();
                Ok((profile, shares))
            })()
            .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Connected(result));
        });
    }
    fn refresh(&mut self) {
        let Some(client) = self.client.clone() else {
            self.connect(false);
            return;
        };
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        self.message = "Refreshing account shares…".into();
        std::thread::spawn(move || {
            let result = client
                .profile()
                .and_then(|p| client.shares().map(|s| (p, Some(s))))
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Connected(result));
        });
    }
    fn action(&mut self, operation: Operation) {
        let Some(client) = self.client.clone() else {
            self.message = "Connect an optional account first".into();
            return;
        };
        self.pending = Some(operation.clone());
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        self.message = "Updating Codewhere metadata; local tunnel is unchanged…".into();
        std::thread::spawn(move || {
            let result = match &operation {
                Operation::Create {
                    slug,
                    destination,
                    key,
                    ..
                } => client.create(slug, destination, key),
                Operation::Extend { id, key } => client.extend(id, key),
                Operation::Revoke { id } => client.revoke(id),
                Operation::Update { id, destination } => client.update(id, destination),
            }
            .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Action(operation, result));
        });
    }
    pub fn handle(
        &mut self,
        key: KeyEvent,
        account_focus: bool,
        service: Option<&str>,
        statuses: &[ShareStatus],
    ) -> bool {
        if self.draft.is_some() {
            if self.job.is_some() {
                return key.code != KeyCode::Char('q');
            }
            if self.pending.is_some() {
                match key.code {
                    KeyCode::Char('t') => {
                        let op = self.pending.clone().unwrap();
                        self.action(op);
                    }
                    KeyCode::Char('c') => {
                        self.pending = None;
                        self.message="Local retry state discarded. Check shares before issuing a different request.".into();
                    }
                    KeyCode::Esc => self.draft = None,
                    _ => {}
                }
                return true;
            }
            match key.code {
                KeyCode::Esc => self.draft = None,
                KeyCode::Backspace => {
                    if self.draft.as_ref().unwrap().existing.is_none() {
                        self.draft.as_mut().unwrap().slug.pop();
                    }
                }
                KeyCode::Char(c) if !c.is_control() => {
                    let draft = self.draft.as_mut().unwrap();
                    if draft.existing.is_none() && draft.slug.len() < 48 {
                        draft.slug.push(c);
                    }
                }
                KeyCode::Enter => {
                    let draft = self.draft.as_ref().unwrap();
                    let url = statuses
                        .iter()
                        .find(|s| {
                            s.service_id == draft.service
                                && matches!(s.provider.as_str(), "quick" | "express")
                                && s.connection != "stopped"
                        })
                        .and_then(|s| s.public_url.clone());
                    if let Some(destination) = url {
                        if let Some(id) = &draft.existing {
                            self.action(Operation::Update {
                                id: id.clone(),
                                destination,
                            });
                        } else {
                            match codewhere::request_key() {
                                Ok(key) => self.action(Operation::Create {
                                    service: draft.service.clone(),
                                    slug: draft.slug.clone(),
                                    destination,
                                    key,
                                }),
                                Err(error) => self.message = error.to_string(),
                            }
                        }
                    } else {
                        self.message="Waiting for this session's Express URL. Sharing/reconnecting is not restarted by this form.".into();
                    }
                }
                _ => {}
            }
            return true;
        }
        if !account_focus {
            return false;
        }
        if self.job.is_some() {
            if let Some(notice) = self.notice.clone() {
                match key.code {
                    KeyCode::Esc => {
                        if let Some(cancel) = &self.cancel {
                            cancel.store(false, Ordering::Relaxed);
                        }
                        self.message = "Cancelling device authorization…".into();
                        return true;
                    }
                    KeyCode::Char('o') => {
                        if let Err(e) = open::that_detached(notice.url) {
                            self.message = e.to_string();
                        }
                        return true;
                    }
                    KeyCode::Char('c') | KeyCode::Char('u') => {
                        let text = if key.code == KeyCode::Char('c') {
                            notice.code
                        } else {
                            notice.url
                        };
                        let result = (|| -> anyhow::Result<()> {
                            if self.clipboard.is_none() {
                                self.clipboard = Some(arboard::Clipboard::new()?);
                            }
                            self.clipboard.as_mut().unwrap().set_text(text)?;
                            Ok(())
                        })();
                        if let Err(e) = result {
                            self.message =
                                format!("Clipboard unavailable: {e}; use the displayed code/URL");
                        }
                        return true;
                    }
                    _ => return false,
                }
            }
            if key.code == KeyCode::Esc
                && let Some(cancel) = &self.cancel
            {
                cancel.store(false, Ordering::Relaxed);
            }
            return matches!(key.code, KeyCode::Enter | KeyCode::Char('e' | 'r' | 'l'));
        }
        match key.code {
            KeyCode::Enter => {
                if self.connected() {
                    self.refresh()
                } else {
                    self.connect(false)
                }
            }
            KeyCode::Char('e') if !self.connected() => self.connect(true),
            KeyCode::Char('r') => self.refresh(),
            KeyCode::Char('l') => {
                if let Some(client) = self.client.clone() {
                    let (tx, rx) = mpsc::channel();
                    self.job = Some(rx);
                    std::thread::spawn(move || {
                        let _ = tx.send(Event::SignedOut(
                            client.logout().map_err(|e| format!("{e:#}")),
                        ));
                    });
                }
            }
            KeyCode::Down => {
                if !self.shares.is_empty() {
                    self.index = (self.index + 1) % self.shares.len()
                }
            }
            KeyCode::Up => {
                if !self.shares.is_empty() {
                    self.index = (self.index + self.shares.len() - 1) % self.shares.len()
                }
            }
            KeyCode::Char('t') => {
                if let Some(op) = self.pending.clone() {
                    self.action(op)
                }
            }
            KeyCode::Char('c') => {
                self.pending = None;
                self.message = "Local retry state discarded; server records are unchanged".into();
            }
            KeyCode::Char('v') | KeyCode::Char('E') | KeyCode::Char('u') => {
                if self.pending.is_some() {
                    self.message="Resolve or discard the pending retry first (t/c). No new extension was issued.".into();
                    return true;
                }
                if let Some(share) = self
                    .shares
                    .get(self.index.min(self.shares.len().saturating_sub(1)))
                    .cloned()
                {
                    match key.code {
                        KeyCode::Char('v') => self.action(Operation::Revoke { id: share.id }),
                        KeyCode::Char('E') => match codewhere::request_key() {
                            Ok(key) => self.action(Operation::Extend { id: share.id, key }),
                            Err(e) => self.message = e.to_string(),
                        },
                        _ => {
                            if let Some(url) = statuses
                                .iter()
                                .find(|s| Some(s.service_id.as_str()) == service)
                                .and_then(|s| s.public_url.clone())
                            {
                                self.action(Operation::Update {
                                    id: share.id,
                                    destination: url,
                                });
                            } else {
                                self.message="Select an existing Express share before updating this destination".into();
                            }
                        }
                    }
                }
            }
            _ => return false,
        }
        true
    }
    pub fn text(&self) -> String {
        if let Some(draft) = &self.draft {
            return format!(
                "Codewhere Redirect — development\nPublic target URL is not commissioned.\n\nSlug: {}\n\nEnter creates/updates · Esc cancels\nExisting slugs stay unchanged.\nThe current Express tunnel stays running.\nVisitors will see the Cloudflare address after redirect.\nServer: 72 hours, ten combined active slugs.\n\n{}",
                crate::clean(&draft.slug),
                self.message
            );
        }
        let mut text = if let Some(profile) = &self.profile {
            format!(
                "Codewhere development account {}\nSession: {}\n{}\n\n",
                crate::clean(&profile.account.id),
                crate::clean(&profile.session.label),
                if self.client.as_ref().is_some_and(Client::ephemeral) {
                    "Explicit in-memory session; sign out before closing to revoke the device."
                } else {
                    "Credentials stored by the OS keyring."
                }
            )
        } else {
            "Codewhere is optional\nProduction is not commissioned. Account controls use an explicitly configured loopback development API.\n\nEnter connects/checks a secure stored session\ne explicitly connects for this process only\n\nExpress and custom sharing need no account.\n".into()
        };
        if let Some(notice) = &self.notice {
            text.push_str(&format!("\nCode: {}\nVerify: {}\nExpires after {} seconds from initiation.\no open · c copy code · u copy URL · Esc cancel\n",notice.code,notice.url,notice.expires_in));
        }
        text.push_str(&format!("\n{}\n\nr refresh · l sign out\n↑↓ select share · v revoke link only\nE explicitly extend 72h · u update destination\nt retry same request/key · c discard local retry\n",self.message));
        if let Some(share) = self
            .shares
            .get(self.index.min(self.shares.len().saturating_sub(1)))
        {
            text.push_str(&format!("\nShare {}/{} · {}\n{}\nDestination: {}\nExpiry: {} · {} seconds remaining (server enforces)\nRevoking this link does not stop Express.\n",self.index+1,self.shares.len(),share.status,share.url,share.destination,share.expires_at,share.expires_at.saturating_sub(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs())));
        }
        text
    }
    pub fn modal(&self) -> bool {
        self.draft.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interrupted_worker_keeps_local_navigation_available() {
        let mut panel = Panel::default();
        let (tx, rx) = mpsc::channel();
        panel.job = Some(rx);
        drop(tx);
        assert!(panel.poll());
        assert!(panel.job.is_none());
        assert!(!panel.handle(
            KeyEvent::new(KeyCode::Tab, crossterm::event::KeyModifiers::NONE),
            true,
            None,
            &[]
        ));
    }
    #[test]
    fn existing_redirect_slug_cannot_be_renamed_in_update_form() {
        let mut panel = Panel::default();
        panel.profile=Some(serde_json::from_value(serde_json::json!({"account":{"id":"user_Fixture"},"session":{"id":"a".repeat(32),"label":"fixture","expires_at":1},"capabilities":{"protocol":"codewhere-portside-v1","capability_version":1,"device_authorization":true,"redirect":true,"direct":false,"active_slug_limit":10,"share_lifetime":259200}})).unwrap());
        panel.links.insert(
            "service".into(),
            Share {
                id: "b".repeat(32),
                slug: "existing-slug".into(),
                method: "redirect".into(),
                url: "https://portside.codewhere.dev/existing-slug".into(),
                destination: "https://fixture.trycloudflare.com".into(),
                created_at: 1,
                expires_at: 2,
                status: "active".into(),
            },
        );
        panel.open_draft("service".into());
        panel.handle(
            KeyEvent::new(KeyCode::Char('x'), crossterm::event::KeyModifiers::NONE),
            false,
            Some("service"),
            &[],
        );
        panel.handle(
            KeyEvent::new(KeyCode::Backspace, crossterm::event::KeyModifiers::NONE),
            false,
            Some("service"),
            &[],
        );
        assert_eq!(panel.draft.as_ref().unwrap().slug, "existing-slug");
        assert!(panel.draft.as_ref().unwrap().existing.is_some());
    }
}
