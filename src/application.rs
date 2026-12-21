use crate::discovery::Service;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::PathBuf,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub prefix: String,
    pub service_id: String,
    #[serde(default)]
    pub strip_prefix: bool,
}
#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub service_id: String,
    pub name: String,
    pub reason: String,
    pub role: String,
    pub eligible: bool,
    pub suggested_prefix: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub code: String,
    pub message: String,
    pub file: Option<PathBuf>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub primary: String,
    pub candidates: Vec<Candidate>,
    pub frameworks: Vec<String>,
    pub diagnostics: Vec<Diagnostic>,
    pub local_endpoints: Vec<String>,
    pub files_examined: usize,
}
#[derive(Clone)]
pub struct ApprovedApplication {
    pub primary: Service,
    pub services: BTreeMap<String, Service>,
    pub routes: Vec<Route>,
    pub analysis: Analysis,
}
impl ApprovedApplication {
    pub fn new(primary: &Service, discovered: &[Service], routes: Vec<Route>) -> Result<Self> {
        ensure!(
            primary.local_url.is_some() && primary.classification != "database",
            "Primary service must be a verified HTTP application"
        );
        let analysis = analyze(primary, discovered);
        let mut services = BTreeMap::from([(primary.id.clone(), primary.clone())]);
        let mut prefixes = BTreeSet::new();
        let mut targets = BTreeSet::new();
        let mut ports = BTreeSet::from([primary.address.port()]);
        for route in &routes {
            validate_prefix(&route.prefix)?;
            ensure!(
                route.service_id != primary.id && targets.insert(route.service_id.clone()),
                "Each additional service needs one unambiguous route; the primary already owns /"
            );
            ensure!(
                prefixes.insert(route.prefix.clone()),
                "Conflicting route prefix {}",
                route.prefix
            );
            let service = discovered
                .iter()
                .find(|s| s.id == route.service_id)
                .context("Approved service disappeared; refresh and confirm services again")?;
            ensure!(
                service.local_url.is_some()
                    && service.protocol == "tcp"
                    && service.classification != "database",
                "Only explicitly approved HTTP services can be routed; databases and raw TCP/UDP cannot be exposed"
            );
            ensure!(
                ports.insert(service.address.port()),
                "Services on the same port with different addresses need native application routing; localhost translation would be ambiguous"
            );
            services.insert(service.id.clone(), service.clone());
        }
        let mut routes = routes;
        routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        Ok(Self {
            primary: primary.clone(),
            services,
            routes,
            analysis,
        })
    }
    pub fn verify_current(&self) -> Result<()> {
        let current = crate::discovery::Discovery::new()?.scan()?;
        self.verify_identity(&current)?;
        ensure!(
            self.services
                .keys()
                .all(|id| current.iter().any(|s| &s.id == id && s.local_url.is_some())),
            "An approved HTTP listener is no longer responding"
        );
        Ok(())
    }
    pub fn verify_identity(&self, current: &[Service]) -> Result<()> {
        for approved in self.services.values() {
            let now = current
                .iter()
                .find(|s| s.id == approved.id)
                .context("An approved listener stopped; confirm services again")?;
            let identity = |s: &Service| {
                s.processes
                    .iter()
                    .map(|p| (p.pid, p.started_at))
                    .collect::<BTreeSet<_>>()
            };
            ensure!(
                now.owner_pids == approved.owner_pids && identity(now) == identity(approved),
                "An approved listener changed owners; confirm services again"
            );
        }
        Ok(())
    }
}
pub fn configuration_key(service: &Service) -> String {
    let project = service
        .processes
        .iter()
        .find_map(|p| p.project_directory.as_ref())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!("{}@{}", service.id, project)
}
pub fn validate_prefix(prefix: &str) -> Result<()> {
    ensure!(
        prefix.starts_with('/')
            && prefix != "/"
            && !prefix.ends_with('/')
            && prefix.len() <= 256
            && !prefix.starts_with("/.portside")
            && !prefix.contains("//")
            && prefix.split('/').skip(1).all(|s| !s.is_empty()
                && s != "."
                && s != ".."
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~'))),
        "Use an unambiguous route prefix such as /api; / and /.portside are reserved"
    );
    Ok(())
}
pub fn analyze(primary: &Service, services: &[Service]) -> Analysis {
    let directories: BTreeSet<_> = primary
        .processes
        .iter()
        .filter_map(|p| p.project_directory.clone())
        .collect();
    let pids: BTreeSet<_> = primary.processes.iter().map(|p| p.pid).collect();
    let parents: BTreeSet<_> = primary
        .processes
        .iter()
        .filter_map(|p| p.parent_pid)
        .filter(|p| *p > 1)
        .collect();
    let mut result = Analysis {
        primary: primary.id.clone(),
        candidates: vec![],
        frameworks: vec![],
        diagnostics: vec![],
        local_endpoints: vec![],
        files_examined: 0,
    };
    if primary.owner_pids.is_empty() {
        result.diagnostics.push(Diagnostic{code:"unknown_owner".into(),message:"The OS did not reveal the listener owner. Portside cannot verify process replacement for this service.".into(),file:None});
    }
    if let Some(framework) = &primary.technology {
        result.frameworks.push(framework.clone());
    }
    let local = regex::Regex::new(
        r"(?i)\b(?:https?|wss?)://(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?",
    )
    .unwrap();
    for directory in &directories {
        let mut pending = vec![(directory.clone(), 0)];
        let mut total = 0;
        while let Some((path, depth)) = pending.pop() {
            if result.files_examined >= 128 || total >= 2 * 1024 * 1024 {
                break;
            }
            let Ok(entries) = std::fs::read_dir(path) else {
                continue;
            };
            let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let name = entry.file_name().to_string_lossy().into_owned();
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_symlink() {
                    continue;
                }
                if kind.is_dir() {
                    if depth < 3
                        && !name.starts_with('.')
                        && ![
                            "node_modules",
                            "target",
                            "dist",
                            "build",
                            "vendor",
                            "venv",
                            "__pycache__",
                        ]
                        .contains(&name.as_str())
                    {
                        pending.push((entry.path(), depth + 1));
                    }
                    continue;
                }
                if !kind.is_file() || result.files_examined >= 128 || total >= 2 * 1024 * 1024 {
                    continue;
                }
                // Never inspect .env files, credentials, generated bundles or dependency lockfiles.
                if name.starts_with('.')
                    || name.contains("lock")
                    || !matches!(
                        entry.path().extension().and_then(|e| e.to_str()),
                        Some(
                            "json"
                                | "js"
                                | "jsx"
                                | "ts"
                                | "tsx"
                                | "vue"
                                | "svelte"
                                | "html"
                                | "css"
                                | "py"
                                | "toml"
                        )
                    )
                {
                    continue;
                }
                let Ok(file) = std::fs::File::open(entry.path()) else {
                    continue;
                };
                let mut bytes = vec![];
                if file.take(65537).read_to_end(&mut bytes).is_err() || bytes.len() > 65536 {
                    continue;
                }
                result.files_examined += 1;
                total += bytes.len();
                let text = String::from_utf8_lossy(&bytes);
                let relative = entry
                    .path()
                    .strip_prefix(directory)
                    .unwrap_or(&entry.path())
                    .to_path_buf();
                for endpoint in local.find_iter(&text) {
                    if !result
                        .local_endpoints
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(endpoint.as_str()))
                    {
                        result.local_endpoints.push(endpoint.as_str().into());
                    }
                }
                if name == "package.json"
                    && let Ok(package) = serde_json::from_str::<serde_json::Value>(&text)
                {
                    for (dependency, label) in [
                        ("vite", "Vite"),
                        ("react", "React"),
                        ("next", "Next.js"),
                        ("vue", "Vue"),
                        ("@sveltejs/kit", "SvelteKit"),
                        ("@angular/core", "Angular"),
                        ("express", "Express"),
                    ] {
                        if package["dependencies"].get(dependency).is_some()
                            || package["devDependencies"].get(dependency).is_some()
                        {
                            result.frameworks.push(label.into());
                        }
                    }
                }
                for (needle, label) in [
                    ("from flask", "Flask"),
                    ("from fastapi", "FastAPI"),
                    ("django", "Django"),
                ] {
                    if text.contains(needle) {
                        result.frameworks.push(label.into());
                    }
                }
                for (needles, code, message) in [
                    (
                        &["EventSource(", "text/event-stream"][..],
                        "sse",
                        "Possible server-sent events: Express does not support SSE. Use a user-managed tunnel that supports streaming.",
                    ),
                    (
                        &["serviceWorker.register", "service-worker"][..],
                        "service_worker",
                        "Service workers need application-specific checks; Direct Codewhere Link cannot safely support normal origin-wide worker registration.",
                    ),
                    (
                        &["localStorage", "indexedDB", "sessionStorage"][..],
                        "storage",
                        "Browser storage detected. Native Express has its own origin; Direct Codewhere sandbox storage may be unavailable.",
                    ),
                    (
                        &["redirect_uri", "callbackUrl", "oauth/callback"][..],
                        "auth_callback",
                        "Authentication callbacks may need the actual public URL registered. Express URLs change when the tunnel is recreated.",
                    ),
                    (
                        &["allowedHosts", "ALLOWED_HOSTS", "server.hmr"][..],
                        "host_configuration",
                        "Host or HMR settings detected. The local proxy preserves local upstream host headers; browser HMR endpoints may still need framework-native configuration.",
                    ),
                    (
                        &[
                            "Content-Security-Policy",
                            "http-equiv=\"Content-Security-Policy\"",
                        ][..],
                        "csp",
                        "Content Security Policy detected. Portside will not weaken CSP to inject its optional localhost adapter.",
                    ),
                ] {
                    if needles.iter().any(|n| text.contains(n))
                        && !result.diagnostics.iter().any(|d| d.code == code)
                    {
                        result.diagnostics.push(Diagnostic {
                            code: code.into(),
                            message: message.into(),
                            file: Some(relative.clone()),
                        });
                    }
                }
            }
        }
    }
    result.frameworks.sort();
    result.frameworks.dedup();
    for service in services {
        if service.id == primary.id {
            continue;
        }
        let same_project = service.processes.iter().any(|p| {
            p.project_directory
                .as_ref()
                .is_some_and(|d| directories.contains(d))
        });
        let related = service.processes.iter().any(|p| {
            pids.contains(&p.pid)
                || p.parent_pid
                    .is_some_and(|id| pids.contains(&id) || parents.contains(&id))
        });
        let referenced = result.local_endpoints.iter().any(|e| {
            reqwest::Url::parse(e)
                .ok()
                .is_some_and(|u| u.port_or_known_default() == Some(service.address.port()))
        });
        if !same_project && !related && !referenced {
            continue;
        }
        let eligible = service.local_url.is_some()
            && service.classification != "database"
            && service.protocol == "tcp";
        let role = if service.classification == "database" {
            "database — stays local"
        } else if !eligible {
            "non-HTTP — stays local"
        } else if service.name.to_lowercase().contains("admin") {
            "administration — excluded by default"
        } else {
            "related HTTP service — approval required"
        };
        let prefix = eligible.then(|| {
            if service.classification == "API" {
                "/api".into()
            } else {
                format!("/service-{}", service.address.port())
            }
        });
        result.candidates.push(Candidate {
            service_id: service.id.clone(),
            name: service.name.clone(),
            reason: if referenced {
                "referenced localhost endpoint"
            } else if same_project {
                "same project directory"
            } else {
                "related process"
            }
            .into(),
            role: role.into(),
            eligible,
            suggested_prefix: prefix,
        });
    }
    if !result.local_endpoints.is_empty() {
        result.diagnostics.push(Diagnostic{code:"localhost".into(),message:"Localhost references found. Only explicitly approved routes can be translated; source files are unchanged. The browser adapter covers common fetch/XHR/WebSocket/history calls, not arbitrary JavaScript or all navigation.".into(),file:None});
    }
    if result.frameworks.is_empty() && primary.local_url.is_some() {
        result
            .frameworks
            .push("HTTP / possible static application".into());
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_project_frameworks_and_references_but_leaves_database_local() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"dependencies":{"vite":"*","react":"*"}}"#,
        )
        .unwrap();
        std::fs::write(
            directory.path().join("main.js"),
            "fetch('http://localhost:5000/api');new EventSource('/events')",
        )
        .unwrap();
        std::fs::write(
            directory.path().join(".env"),
            "PRIVATE_URL=http://localhost:9090",
        )
        .unwrap();
        let make = |id: &str, port: u16, class: &str| Service {
            id: id.into(),
            address: format!("127.0.0.1:{port}").parse().unwrap(),
            protocol: "tcp".into(),
            owner_pids: vec![port as u32],
            processes: vec![crate::discovery::Process {
                pid: port as u32,
                parent_pid: Some(99),
                name: id.into(),
                executable: None,
                command: vec![],
                project_directory: Some(directory.path().into()),
                started_at: 1,
                uptime_seconds: 1,
                cpu_percent: None,
                memory_bytes: 1,
            }],
            name: id.into(),
            technology: None,
            classification: class.into(),
            local_url: (class != "database").then(|| format!("http://127.0.0.1:{port}")),
            http_status: Some(200),
            status: "listening".into(),
            connections: vec![],
        };
        let primary = make("front", 3000, "website");
        let api = make("api", 5000, "API");
        let database = make("db", 5432, "database");
        let services = vec![primary.clone(), api, database];
        let analysis = analyze(&primary, &services);
        assert!(analysis.frameworks.contains(&"Vite".into()));
        assert!(analysis.frameworks.contains(&"React".into()));
        assert!(
            analysis
                .local_endpoints
                .iter()
                .any(|e| e.ends_with(":5000"))
        );
        assert!(
            !analysis
                .local_endpoints
                .iter()
                .any(|e| e.ends_with(":9090"))
        );
        assert!(analysis.diagnostics.iter().any(|d| d.code == "sse"));
        assert!(
            !analysis
                .candidates
                .iter()
                .find(|c| c.service_id == "db")
                .unwrap()
                .eligible
        );
        assert!(
            ApprovedApplication::new(
                &primary,
                &services,
                vec![Route {
                    prefix: "/db".into(),
                    service_id: "db".into(),
                    strip_prefix: false
                }]
            )
            .is_err()
        );
    }
    #[test]
    fn route_boundaries_and_conflicts() {
        for p in [
            "/",
            "api",
            "/api/",
            "/api/../db",
            "/a%2fb",
            "//admin",
            "/.portside/runtime.js",
        ] {
            assert!(validate_prefix(p).is_err(), "{p}");
        }
        for p in ["/api", "/api/v1", "/socket.io"] {
            assert!(validate_prefix(p).is_ok());
        }
    }
}
