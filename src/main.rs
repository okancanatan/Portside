mod account_ui;
mod application;
mod cloudflared;
mod codewhere;
mod config;
mod discovery;
mod mcp;
mod proxy;
mod sharing;
mod ui;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use discovery::{Discovery, Service};
use std::{
    io::IsTerminal,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Parser)]
#[command(
    version,
    about = "Discover local services and share websites from your terminal"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}
#[derive(Subcommand)]
enum Commands {
    #[command(name = "__tunnel", hide = true)]
    TunnelSupervisor {
        executable: PathBuf,
        #[arg(last = true)]
        arguments: Vec<std::ffi::OsString>,
    },
    /// Open the persistent Port Manager workspace
    Manager,
    /// Discover TCP listeners and bound UDP sockets
    Scan {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        watch: bool,
    },
    /// Inspect one exact listener ID (from scan --json)
    Inspect { id: String },
    /// Share a verified website until Ctrl-C; uses independent infrastructure
    Share {
        id: String,
        #[arg(long, default_value = "express")]
        provider: String,
        /// Explicitly approve a route, preserving its prefix: /api=tcp/127.0.0.1:5000
        #[arg(long)]
        route: Vec<String>,
        /// Explicitly approve a route and remove its prefix before forwarding
        #[arg(long)]
        strip_route: Vec<String>,
        /// Ignore saved route bindings and share only this primary service
        #[arg(long, conflicts_with_all=["route","strip_route"])]
        primary_only: bool,
        /// Approve the displayed service plan without an interactive prompt
        #[arg(long)]
        yes: bool,
    },
    /// Analyze an application's related services and compatibility without publishing
    App { id: String },
    /// Install or inspect the official cloudflared executable
    Cloudflared {
        #[command(subcommand)]
        command: CloudflaredCommand,
    },
    /// Inspect and configure independently managed Cloudflare tunnels
    Provider {
        #[command(subcommand)]
        command: ProviderCommand,
    },
    /// Optional Codewhere account sessions
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Manage optional Codewhere Redirect links (does not launch or stop tunnels)
    Redirect {
        #[command(subcommand)]
        command: RedirectCommand,
    },
    /// Serve MCP over stdio. Shares belong to this server process
    Mcp {
        #[arg(long)]
        allow_sharing: bool,
    },
    /// Save installation preferences and optionally merge JSON MCP configuration
    Install {
        #[arg(long, default_value_t=false, action=clap::ArgAction::Set)]
        update_checks: bool,
        #[arg(long)]
        mcp_config: Option<PathBuf>,
        #[arg(long)]
        allow_sharing: bool,
    },
}
#[derive(Subcommand)]
enum ProviderCommand {
    List,
    /// Register an existing locally managed HTTP tunnel; DNS must already route to it
    Add {
        name: String,
        #[arg(long)]
        tunnel: String,
        #[arg(long)]
        hostname: String,
        #[arg(long)]
        credentials: PathBuf,
    },
    Remove {
        name: String,
    },
    /// Explicitly create DNS routing for a configured hostname (requires cloudflared login)
    RouteDns {
        name: String,
    },
}
#[derive(Subcommand)]
enum CloudflaredCommand {
    Status,
    Install {
        #[arg(long)]
        yes: bool,
    },
}
#[derive(Subcommand)]
enum AuthCommand {
    Status,
    Connect {
        #[arg(long, default_value = "Portside CLI")]
        label: String,
        #[arg(long)]
        no_browser: bool,
    },
    SignOut {
        #[arg(long)]
        local_only: bool,
    },
    /// Pin an authorized loopback development API; production remains gated
    ConfigureDevelopment {
        origin: String,
    },
}
#[derive(Subcommand)]
enum RedirectCommand {
    List,
    Get {
        id: String,
    },
    Create {
        slug: String,
        #[arg(long)]
        destination: String,
        #[arg(long)]
        key: Option<String>,
    },
    Update {
        id: String,
        #[arg(long)]
        destination: String,
    },
    Extend {
        id: String,
        #[arg(long)]
        key: Option<String>,
    },
    Revoke {
        id: String,
    },
}
fn main() {
    if let Err(error) = run() {
        eprintln!("portside: {error:#}");
        std::process::exit(1);
    }
}
fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command.unwrap_or_else(|| {
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            Commands::Manager
        } else {
            Commands::Scan {
                json: false,
                watch: false,
            }
        }
    }) {
        Commands::Manager => ui::run(),
        Commands::TunnelSupervisor {
            executable,
            arguments,
        } => sharing::supervise(executable, arguments),
        Commands::Scan { json, watch } => {
            let running = signal_flag()?;
            let mut discovery = Discovery::new()?;
            loop {
                let services = discovery.scan()?;
                if json {
                    println!("{}", serde_json::to_string(&services)?);
                } else {
                    println!("  PORTSIDE  ·  {} listeners", services.len());
                    for s in &services {
                        println!(
                            "  {:<30} {:<7} {:<19} {}",
                            s.id,
                            s.status,
                            s.classification,
                            clean(&s.name)
                        );
                    }
                }
                if !watch || !running.load(Ordering::Relaxed) {
                    break;
                }
                for _ in 0..30 {
                    if !running.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
            Ok(())
        }
        Commands::Inspect { id } => {
            let service = select_service(&mut Discovery::new()?, &id)?;
            println!("{}", serde_json::to_string_pretty(&service)?);
            Ok(())
        }
        Commands::App { id } => {
            let services = Discovery::new()?.scan()?;
            let service = services
                .iter()
                .find(|s| s.id == id)
                .context("Listener not found")?;
            println!(
                "{}",
                serde_json::to_string_pretty(&application::analyze(service, &services))?
            );
            Ok(())
        }
        Commands::Cloudflared { command } => match command {
            CloudflaredCommand::Status => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&sharing::provider_info())?
                );
                Ok(())
            }
            CloudflaredCommand::Install { yes } => {
                eprintln!("{}", cloudflared::TERMS);
                ensure_confirmation(
                    yes,
                    "Download and verify official cloudflared in Portside's user directory?",
                )?;
                let path = cloudflared::install(|message| eprintln!("{message}"))?;
                println!("{}", path.display());
                Ok(())
            }
        },
        Commands::Share {
            id,
            provider,
            route,
            strip_route,
            primary_only,
            yes,
        } => {
            if provider.starts_with("codewhere-") {
                bail!(
                    "Use Port Manager for integrated Codewhere Redirect, or start Express and use portside redirect create. Production is not commissioned; Direct remains disabled"
                );
            }
            if provider == "custom" {
                bail!("Select a named custom provider from portside provider list");
            }
            let services = Discovery::new()?.scan()?;
            let service = services
                .iter()
                .find(|s| s.id == id)
                .context("Listener not found")?;
            let initial_config = config::Config::load()?;
            if !["express", "quick"].contains(&provider.as_str())
                && !initial_config.providers.contains_key(&provider)
            {
                bail!("Unknown provider; use portside provider list");
            }
            let mut routes = if !primary_only && route.is_empty() && strip_route.is_empty() {
                initial_config
                    .application_routes
                    .get(&application::configuration_key(service))
                    .cloned()
                    .unwrap_or_default()
            } else {
                vec![]
            };
            for (values, strip_prefix) in [(&route, false), (&strip_route, true)] {
                for value in values {
                    let (prefix, id) = value
                        .split_once('=')
                        .context("Routes use /prefix=tcp/127.0.0.1:PORT")?;
                    routes.push(application::Route {
                        prefix: prefix.into(),
                        service_id: id.into(),
                        strip_prefix,
                    });
                }
            }
            let app = application::ApprovedApplication::new(service, &services, routes)?;
            eprintln!(
                "Share {} using {provider}. Application stays on this device.",
                clean(&service.name)
            );
            for service in app.services.values() {
                eprintln!("  APPROVE {} {}", service.id, clean(&service.name));
            }
            for route in &app.routes {
                eprintln!(
                    "  {} → {} ({})",
                    route.prefix,
                    route.service_id,
                    if route.strip_prefix {
                        "strip prefix"
                    } else {
                        "preserve prefix"
                    }
                );
            }
            for candidate in &app.analysis.candidates {
                if !app.services.contains_key(&candidate.service_id) {
                    eprintln!("  EXCLUDED {} · {}", candidate.service_id, candidate.role);
                }
            }
            for diagnostic in &app.analysis.diagnostics {
                eprintln!("  {}: {}", diagnostic.code, diagnostic.message);
            }
            if provider == "express" || provider == "quick" {
                eprintln!("{}", cloudflared::TERMS);
            }
            ensure_confirmation(yes, "Publish only the approved services above?")?;
            if cloudflared::find().is_err() {
                eprintln!("{}", cloudflared::TERMS);
                ensure_confirmation(yes, "Download the official cloudflared executable?")?;
                cloudflared::install(|m| eprintln!("{m}"))?;
            }

            let config = config::Config::update(|config| {
                config
                    .application_routes
                    .insert(application::configuration_key(service), app.routes.clone());
                Ok(())
            })?;
            let running = signal_flag()?;
            let mut sharing = sharing::Sharing::default();
            sharing.start_application(app, &provider, &config)?;
            eprintln!(
                "Sharing {} through {provider}; Ctrl-C stops the tunnel.",
                service.local_url.as_deref().unwrap_or("")
            );
            let mut previous = String::new();
            while running.load(Ordering::Relaxed) {
                for status in sharing.statuses() {
                    let line = serde_json::to_string(&status)?;
                    if line != previous {
                        println!("{line}");
                        previous = line;
                    }
                    if status.connection == "stopped" {
                        bail!("Tunnel stopped; check the reported connection error");
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            sharing.stop(&service.id)
        }
        Commands::Provider { command } => {
            let config = config::Config::load()?;
            match command {
                ProviderCommand::List => println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"detected":sharing::provider_info(), "configured":config.providers})
                    )?
                ),
                ProviderCommand::Add {
                    name,
                    tunnel,
                    hostname,
                    credentials,
                } => {
                    validate_provider_name(&name)?;
                    let provider = config::Provider {
                        tunnel,
                        hostname,
                        credentials,
                    };
                    provider.validate()?;
                    config::Config::update(|config| {
                        config.providers.insert(name, provider);
                        Ok(())
                    })?;
                }
                ProviderCommand::Remove { name } => {
                    config::Config::update(|config| {
                        config.providers.remove(&name).context("Unknown provider")?;
                        Ok(())
                    })?;
                }
                ProviderCommand::RouteDns { name } => {
                    let provider = config.providers.get(&name).context("Unknown provider")?;
                    provider.validate()?;
                    let status = std::process::Command::new(cloudflared::find()?)
                        .args([
                            "tunnel",
                            "route",
                            "dns",
                            &provider.tunnel,
                            &provider.hostname,
                        ])
                        .status()?;
                    if !status.success() {
                        bail!("cloudflared DNS routing failed");
                    }
                }
            }
            Ok(())
        }
        Commands::Auth { command } => match command {
            AuthCommand::ConfigureDevelopment { origin } => {
                codewhere::configure_development(&origin)?;
                println!(
                    "Development account API pinned to loopback. Production remains unavailable; Express/custom settings are unchanged."
                );
                Ok(())
            }
            AuthCommand::Status => {
                if codewhere::stored_account()?.is_none() {
                    println!(
                        "Not connected. Codewhere production is not commissioned. Express/custom sharing needs no account."
                    );
                    return Ok(());
                }
                let profile = codewhere::Client::configured(false)?.profile()?;
                println!("{}", serde_json::to_string_pretty(&profile)?);
                Ok(())
            }
            AuthCommand::Connect { label, no_browser } => {
                let client = codewhere::Client::configured(false)?;
                let running = signal_flag()?;
                let profile=client.connect(&label,&running,|notice|{
                    println!("Code: {}\nVerify: {}\nExpires in {} seconds. Approve the device in your browser; Ctrl-C cancels.",notice.code,notice.url,notice.expires_in);
                    if !no_browser && open::that_detached(&notice.url).is_err(){eprintln!("Could not open a browser. Open the verification URL on another device.");}
                })?;
                println!(
                    "Connected to Codewhere account {}. Credentials are held in the OS secure store.",
                    clean(&profile.account.id)
                );
                Ok(())
            }
            AuthCommand::SignOut { local_only } => {
                if local_only {
                    println!("{}", codewhere::sign_out_local()?);
                } else if codewhere::stored_account()?.is_none() {
                    println!("Not connected; no stored account session. Express is unchanged.");
                } else {
                    println!("{}", codewhere::Client::configured(false)?.logout()?);
                }
                Ok(())
            }
        },
        Commands::Redirect { command } => {
            let client = codewhere::Client::configured(false)?;
            if client.development() {
                eprintln!(
                    "Development account API: returned production-target URLs are not proof of public deployment."
                );
            }
            let value = match command {
                RedirectCommand::List => serde_json::to_value(client.shares()?)?,
                RedirectCommand::Get { id } => serde_json::to_value(client.get(&id)?)?,
                RedirectCommand::Create {
                    slug,
                    destination,
                    key,
                } => {
                    let key = key.map(Ok).unwrap_or_else(codewhere::request_key)?;
                    eprintln!("Request key: {key}. Reuse this key if the response is uncertain.");
                    serde_json::to_value(client.create(&slug, &destination, &key)?)?
                }
                RedirectCommand::Update { id, destination } => {
                    serde_json::to_value(client.update(&id, &destination)?)?
                }
                RedirectCommand::Extend { id, key } => {
                    let key = key.map(Ok).unwrap_or_else(codewhere::request_key)?;
                    eprintln!(
                        "Explicit 72-hour extension. Request key: {key}. Reuse this key on retry."
                    );
                    serde_json::to_value(client.extend(&id, &key)?)?
                }
                RedirectCommand::Revoke { id } => {
                    eprintln!("Revoking only the Codewhere link. The Express tunnel is unchanged.");
                    serde_json::to_value(client.revoke(&id)?)?
                }
            };
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(())
        }
        Commands::Mcp { allow_sharing } => mcp::run(allow_sharing),
        Commands::Install {
            update_checks,
            mcp_config,
            allow_sharing,
        } => {
            config::Config::update(|config| {
                config.update_checks = update_checks;
                Ok(())
            })?;
            let executable = std::env::current_exe()?;
            let mut args = vec!["mcp"];
            if allow_sharing {
                args.push("--allow-sharing");
            }
            let entry = serde_json::json!({"command":executable,"args":args});
            if let Some(path) = mcp_config {
                install_mcp(&path, entry)?;
                println!("MCP configuration saved to {}", path.display());
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"mcpServers":{"portside":entry}})
                    )?
                );
            }
            println!(
                "Preferences: {}. Update checks {} (updater not yet implemented).",
                config::path()?.display(),
                if update_checks { "enabled" } else { "disabled" }
            );
            Ok(())
        }
    }
}
fn ensure_confirmation(yes: bool, prompt: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    anyhow::ensure!(
        std::io::stdin().is_terminal(),
        "{prompt} Pass --yes only after explicitly approving the service plan."
    );
    use std::io::Write;
    eprint!("{prompt} [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    anyhow::ensure!(
        answer.trim().eq_ignore_ascii_case("y"),
        "Cancelled; nothing was published"
    );
    Ok(())
}
pub fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control() && !matches!(*c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{200e}'|'\u{200f}')).collect()
}
pub fn validate_provider_name(name: &str) -> Result<()> {
    if [
        "quick",
        "express",
        "codewhere-redirect",
        "codewhere-direct",
        "custom",
    ]
    .contains(&name)
        || name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!(
            "Choose a provider name using letters, numbers, - or _; sharing method names are reserved"
        );
    }
    Ok(())
}
pub fn select_service(discovery: &mut Discovery, id: &str) -> Result<Service> {
    discovery
        .scan()?
        .into_iter()
        .find(|s| s.id == id)
        .context("Listener not found; run portside scan to get its current exact ID")
}
fn signal_flag() -> Result<Arc<AtomicBool>> {
    let running = Arc::new(AtomicBool::new(true));
    let flag = running.clone();
    ctrlc::set_handler(move || flag.store(false, Ordering::Relaxed))?;
    Ok(running)
}
fn install_mcp(path: &std::path::Path, entry: serde_json::Value) -> Result<()> {
    let mut document: serde_json::Value = match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .context("MCP config must be JSON (Claude Desktop / Cursor style)")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(e) => return Err(e.into()),
    };
    let object = document
        .as_object_mut()
        .context("MCP configuration must be an object")?;
    let servers = object
        .entry("mcpServers")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .context("mcpServers must be an object")?;
    if let Some(existing) = servers.get("portside")
        && existing != &entry
    {
        bail!("Existing portside MCP configuration differs; it was not overwritten");
    }
    servers.insert("portside".into(), entry);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(&mut temp, &document)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_labels_cannot_inject_controls_or_direction_overrides() {
        assert_eq!(clean("safe\x1b\n\u{202e}name"), "safename");
    }
    #[test]
    fn install_preserves_other_servers_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.json");
        std::fs::write(
            &path,
            r#"{"other":true,"mcpServers":{"existing":{"command":"x"}}}"#,
        )
        .unwrap();
        install_mcp(&path, serde_json::json!({"command":"portside"})).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["mcpServers"]["existing"]["command"], "x");
        assert_eq!(doc["other"], true);
        assert!(install_mcp(&path, serde_json::json!({"command":"different"})).is_err());
        assert_eq!(bytes, std::fs::read(path).unwrap());
    }
}
