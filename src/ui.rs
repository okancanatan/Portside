use crate::{
    application::{Analysis, ApprovedApplication, Route},
    clean,
    config::{Config, Provider},
    discovery::{Discovery, Service},
    sharing::{ShareStatus, Sharing},
};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
};
use std::{
    io::IsTerminal,
    sync::mpsc::{self, Receiver, SyncSender},
    time::{Duration, Instant},
};

const CYAN: Color = Color::Rgb(102, 217, 237);
const BLUE: Color = Color::Rgb(87, 139, 250);
const VIOLET: Color = Color::Rgb(161, 138, 245);
const MUTED: Color = Color::Rgb(142, 155, 185);
const TEXT: Color = Color::Rgb(225, 232, 250);
const NAVY: Color = Color::Rgb(8, 13, 32);
const FILTERS: [&str; 5] = ["all", "web", "database", "tcp", "udp"];
#[derive(Default)]
struct State {
    services: Vec<Service>,
    selected: Option<String>,
    index: usize,
    query: String,
    searching: bool,
    filter: usize,
    sort_name: bool,
    focus: usize,
    option: usize,
    provider: usize,
    message: String,
    stale: bool,
    scroll: u16,
    confirmation: Option<crate::discovery::Process>,
    form: Option<ProviderForm>,
    review: Option<ShareReview>,
    analysis: Option<Analysis>,
    clipboard: Option<arboard::Clipboard>,
    account: crate::account_ui::Panel,
    redirect_after_start: bool,
    install_offer: bool,
    install_job: Option<Receiver<InstallEvent>>,
    start_job: Option<Receiver<(Sharing, Result<ShareStatus, String>)>>,
}
struct ShareReview {
    primary: Service,
    analysis: Analysis,
    routes: Vec<Route>,
    index: usize,
    manual: Option<(String, bool)>,
}
enum InstallEvent {
    Progress(String),
    Done(Result<std::path::PathBuf, String>),
}
struct ProviderForm {
    fields: [String; 4],
    field: usize,
}
impl State {
    fn visible(&self) -> Vec<&Service> {
        let query = self.query.to_lowercase();
        let mut result: Vec<_> = self
            .services
            .iter()
            .filter(|s| {
                (match self.filter {
                    1 => s.local_url.is_some(),
                    2 => s.classification == "database",
                    3 => s.protocol == "tcp",
                    4 => s.protocol == "udp",
                    _ => true,
                }) && format!(
                    "{} {} {} {}",
                    s.id,
                    s.name,
                    s.classification,
                    s.technology.as_deref().unwrap_or("")
                )
                .to_lowercase()
                .contains(&query)
            })
            .collect();
        if self.sort_name {
            result.sort_by_key(|s| s.name.to_lowercase());
        }
        result
    }
    fn reconcile(&mut self) {
        let visible = self.visible();
        let index = self
            .selected
            .as_ref()
            .and_then(|id| visible.iter().position(|s| &s.id == id))
            .unwrap_or(self.index.min(visible.len().saturating_sub(1)));
        let selected = visible.get(index).map(|s| s.id.clone());
        self.index = index;
        if self.selected != selected {
            self.option = 0;
            self.scroll = 0;
            self.analysis = None;
        }
        self.selected = selected;
        self.option = self.option.min(self.options().len().saturating_sub(1));
    }
    fn current(&self) -> Option<&Service> {
        self.selected
            .as_ref()
            .and_then(|id| self.services.iter().find(|s| &s.id == id))
    }
    fn options(&self) -> Vec<&'static str> {
        let mut options = vec!["Overview", "Process", "Resources", "Connections"];
        if self.current().is_some_and(|s| s.local_url.is_some()) {
            options.extend([
                "Local access",
                "Public sharing",
                "Compatibility",
                "Sharing logs",
                "Custom domain",
            ]);
        }
        options
    }
    fn move_selection(&mut self, delta: isize) {
        let visible = self.visible();
        if visible.is_empty() {
            return;
        }
        let index = (self.index as isize + delta).rem_euclid(visible.len() as isize) as usize;
        let selected = Some(visible[index].id.clone());
        self.index = index;
        self.selected = selected;
        self.option = 0;
        self.analysis = None;
        self.scroll = 0;
    }
}
fn worker() -> (Receiver<Result<Vec<Service>, String>>, SyncSender<()>) {
    let (tx, rx) = mpsc::sync_channel(1);
    let (refresh_tx, refresh_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut discovery = match Discovery::new() {
            Ok(d) => d,
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
                return;
            }
        };
        loop {
            let result = discovery.scan().map_err(|e| format!("{e:#}"));
            if tx.send(result).is_err() {
                break;
            }
            if let Err(mpsc::RecvTimeoutError::Disconnected) =
                refresh_rx.recv_timeout(Duration::from_secs(3))
            {
                break;
            }
        }
    });
    (rx, refresh_tx)
}
pub fn run() -> Result<()> {
    anyhow::ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "Port Manager needs an interactive terminal; use portside scan --json when headless"
    );
    let config = Config::load()?;
    let mut terminal = ratatui::init();
    let result = workspace(&mut terminal, config);
    ratatui::restore();
    result
}
fn workspace(terminal: &mut DefaultTerminal, mut config: Config) -> Result<()> {
    let (updates, refresh) = worker();
    let mut sharing = Sharing::default();
    let mut state = State {
        message: "Discovering local services · no account required".into(),
        ..State::default()
    };
    let mut statuses = vec![];
    let mut last = Instant::now();
    let mut redraw = true;
    loop {
        if state.account.poll() {
            if state.account.take_preferred_service().as_ref() == state.selected.as_ref()
                && state.selected.is_some()
            {
                state.provider = 1;
            }
            state.message = state.account.message.clone();
            redraw = true;
        }
        if let Some(event) = state.install_job.as_ref().and_then(|rx| rx.try_recv().ok()) {
            match event {
                InstallEvent::Progress(message) => state.message = message,
                InstallEvent::Done(result) => {
                    state.install_job = None;
                    match result {
                        Ok(_) => {
                            if let Some(review) = state.review.take() {
                                begin_share(review, &mut state, &config, &mut sharing);
                            }
                        }
                        Err(error) => state.message = error,
                    }
                }
            }
            redraw = true;
        }
        if let Some((owned, result)) = state.start_job.as_ref().and_then(|rx| rx.try_recv().ok()) {
            sharing = owned;
            state.start_job = None;
            state.message = match result {
                Ok(status) => {
                    if state.redirect_after_start {
                        state.account.open_draft(status.service_id);
                        state.redirect_after_start = false;
                    }
                    "Share starting. Public transport check pending. Application still runs on this device.".into()
                }
                Err(error) => {
                    state.redirect_after_start = false;
                    error
                }
            };
            redraw = true;
        }
        if let Ok(result) = updates.try_recv() {
            match result {
                Ok(services) => {
                    state.services = services;
                    state.stale = false;
                    state.reconcile();
                }
                Err(error) => {
                    state.stale = true;
                    state.message = error;
                }
            }
            redraw = true;
        }
        if last.elapsed() > Duration::from_millis(250) {
            statuses = sharing.statuses();
            last = Instant::now();
            redraw = true;
        }
        if redraw {
            terminal.draw(|f| render(f, &state, &config, &statuses))?;
            redraw = false;
        }
        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    if key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        break;
                    }
                    if handle_key(
                        key,
                        &mut state,
                        &mut config,
                        &mut sharing,
                        &statuses,
                        &refresh,
                    )? {
                        break;
                    }
                    redraw = true;
                }
                Event::Resize(..) => redraw = true,
                _ => {}
            }
        }
    }
    Ok(())
}
fn handle_key(
    key: KeyEvent,
    state: &mut State,
    config: &mut Config,
    sharing: &mut Sharing,
    statuses: &[ShareStatus],
    refresh: &SyncSender<()>,
) -> Result<bool> {
    if state
        .account
        .handle(key, state.focus == 3, state.selected.as_deref(), statuses)
    {
        state.message = state.account.message.clone();
        return Ok(false);
    }
    if state.install_offer {
        if key.code == KeyCode::PageDown {
            state.scroll = state.scroll.saturating_add(5);
            return Ok(false);
        }
        if key.code == KeyCode::PageUp {
            state.scroll = state.scroll.saturating_sub(5);
            return Ok(false);
        }
        state.install_offer = false;
        if key.code == KeyCode::Char('y') {
            let (tx, rx) = mpsc::channel();
            state.install_job = Some(rx);
            std::thread::spawn(move || {
                let result = crate::cloudflared::install(|m| {
                    let _ = tx.send(InstallEvent::Progress(m.into()));
                })
                .map_err(|e| format!("{e:#}"));
                let _ = tx.send(InstallEvent::Done(result));
            });
            state.message = "Installing official cloudflared…".into();
        } else {
            state.review = None;
            state.message = "Download cancelled; nothing was published".into();
        }
        return Ok(false);
    }
    if state.start_job.is_some() || state.install_job.is_some() {
        if key.code == KeyCode::Char('q') {
            return Ok(true);
        }
        return Ok(false);
    }
    if let Some(review) = state.review.as_mut() {
        if key.code == KeyCode::PageDown {
            state.scroll = state.scroll.saturating_add(5);
            return Ok(false);
        }
        if key.code == KeyCode::PageUp {
            state.scroll = state.scroll.saturating_sub(5);
            return Ok(false);
        }
        if let Some((text, strip)) = review.manual.as_mut() {
            match key.code {
                KeyCode::Esc => review.manual = None,
                KeyCode::Backspace => {
                    text.pop();
                }
                KeyCode::Char(c) if !c.is_control() => text.push(c),
                KeyCode::Enter => {
                    if let Some((prefix, id)) = text.split_once('=') {
                        let route = Route {
                            prefix: prefix.into(),
                            service_id: id.into(),
                            strip_prefix: *strip,
                        };
                        let mut proposed = review.routes.clone();
                        proposed.push(route);
                        match ApprovedApplication::new(
                            &review.primary,
                            &state.services,
                            proposed.clone(),
                        ) {
                            Ok(_) => {
                                review.routes = proposed;
                                review.manual = None;
                            }
                            Err(e) => state.message = format!("{e:#}"),
                        }
                    } else {
                        state.message = "Use /prefix=tcp/127.0.0.1:PORT".into();
                    }
                }
                _ => {}
            }
            return Ok(false);
        }
        match key.code {
            KeyCode::Esc => state.review = None,
            KeyCode::Down => {
                if !review.analysis.candidates.is_empty() {
                    review.index = (review.index + 1) % review.analysis.candidates.len();
                }
            }
            KeyCode::Up => {
                if !review.analysis.candidates.is_empty() {
                    review.index = (review.index + review.analysis.candidates.len() - 1)
                        % review.analysis.candidates.len();
                }
            }
            KeyCode::Char('c') => review.routes.clear(),
            KeyCode::Char('m') => {
                review.manual = Some((String::new(), false));
                state.scroll = 0;
            }
            KeyCode::Char('M') => {
                review.manual = Some((String::new(), true));
                state.scroll = 0;
            }
            KeyCode::Char(' ') => {
                if let Some(candidate) = review.analysis.candidates.get(review.index) {
                    if !candidate.eligible {
                        state.message="This service stays local; raw TCP, UDP and databases cannot be published".into();
                    } else if review
                        .routes
                        .iter()
                        .any(|r| r.service_id == candidate.service_id)
                    {
                        review
                            .routes
                            .retain(|r| r.service_id != candidate.service_id);
                    } else if let Some(prefix) = &candidate.suggested_prefix {
                        if review.routes.iter().any(|r| r.prefix == *prefix) {
                            state.message =
                                "Route conflict. Use m to assign a different prefix.".into();
                        } else {
                            review.routes.push(Route {
                                prefix: prefix.clone(),
                                service_id: candidate.service_id.clone(),
                                strip_prefix: prefix != "/api",
                            });
                        }
                    }
                }
            }
            KeyCode::Enter => {
                if crate::cloudflared::find().is_err() {
                    state.install_offer = true;
                } else if let Some(review) = state.review.take() {
                    begin_share(review, state, config, sharing);
                }
            }
            _ => {}
        }
        return Ok(false);
    }
    if let Some(process) = state.confirmation.clone() {
        state.confirmation = None;
        if key.code == KeyCode::Char('y') {
            state.message = match crate::discovery::terminate(&process) {
                Ok(()) => "Termination requested".into(),
                Err(e) => format!("{e:#}"),
            };
            let _ = refresh.try_send(());
        }
        return Ok(false);
    }
    if let Some(form) = state.form.as_mut() {
        match key.code {
            KeyCode::Esc => state.form = None,
            KeyCode::Tab | KeyCode::Down => form.field = (form.field + 1) % 4,
            KeyCode::BackTab | KeyCode::Up => form.field = (form.field + 3) % 4,
            KeyCode::Backspace => {
                form.fields[form.field].pop();
            }
            KeyCode::Char(c) if !c.is_control() => {
                form.fields[form.field].push(c);
            }
            KeyCode::Enter => {
                let [name, tunnel, hostname, credentials] = form.fields.clone();
                let provider = Provider {
                    tunnel,
                    hostname,
                    credentials: credentials.into(),
                };
                let result = crate::validate_provider_name(&name)
                    .and_then(|_| provider.validate())
                    .and_then(|_| {
                        *config = Config::update(|config| {
                            config.providers.insert(name, provider);
                            Ok(())
                        })?;
                        Ok(())
                    });
                match result {
                    Ok(()) => {
                        state.form = None;
                        state.message="Provider saved. DNS must already route to the tunnel; use provider route-dns explicitly if needed.".into();
                    }
                    Err(e) => state.message = format!("{e:#}"),
                }
            }
            _ => {}
        }
        return Ok(false);
    }
    if state.searching {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => state.searching = false,
            KeyCode::Backspace => {
                state.query.pop();
            }
            KeyCode::Char(c) if !c.is_control() => state.query.push(c),
            _ => {}
        }
        state.reconcile();
        return Ok(false);
    }
    match key.code {
        KeyCode::Char('q') => return Ok(true),
        KeyCode::Tab => state.focus = (state.focus + 1) % 4,
        KeyCode::BackTab => state.focus = (state.focus + 3) % 4,
        KeyCode::Char('a') => state.focus = 3,
        KeyCode::Esc => state.focus = 0,
        KeyCode::Char('/') => {
            state.searching = true;
            state.focus = 0;
        }
        KeyCode::Char('f') => {
            state.filter = (state.filter + 1) % FILTERS.len();
            state.reconcile();
        }
        KeyCode::Char('s') => {
            state.sort_name = !state.sort_name;
            state.reconcile();
        }
        KeyCode::Char('r') => {
            state.analysis = None;
            let _ = refresh.try_send(());
            state.message = "Refreshing discovery".into();
        }
        KeyCode::PageDown => state.scroll = state.scroll.saturating_add(5),
        KeyCode::PageUp => state.scroll = state.scroll.saturating_sub(5),
        KeyCode::Down | KeyCode::Char('j') => {
            if state.focus == 0 {
                state.move_selection(1);
            } else if state.focus == 1 {
                state.option = (state.option + 1) % state.options().len();
                state.scroll = 0;
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if state.focus == 0 {
                state.move_selection(-1);
            } else if state.focus == 1 {
                state.option = (state.option + state.options().len() - 1) % state.options().len();
            }
        }
        KeyCode::Right | KeyCode::Enter => state.focus = (state.focus + 1).min(3),
        KeyCode::Left => state.focus = state.focus.saturating_sub(1),
        KeyCode::Char('p') => state.provider = (state.provider + 1) % provider_names(config).len(),
        KeyCode::Char('n') if state.options().get(state.option) == Some(&"Custom domain") => {
            state.form = Some(ProviderForm {
                fields: Default::default(),
                field: 0,
            });
            state.focus = 2;
            state.scroll = 0;
        }
        KeyCode::Char('S') if state.options().get(state.option) == Some(&"Public sharing") => {
            if state.stale {
                state.message = "Discovery is stale; refresh before sharing".into();
            } else if let Some(service) = state.current().cloned() {
                let provider = provider_names(config)
                    [state.provider.min(provider_names(config).len() - 1)]
                .clone();
                if provider == "codewhere-direct" {
                    state.message="Direct remains disabled pending gateway/isolation proof; Express remains available".into();
                } else if provider == "codewhere-redirect" && !state.account.connected() {
                    state.focus = 3;
                    state.message="Connect an optional account first, or choose Express for account-free sharing".into();
                } else if provider == "codewhere-redirect"
                    && statuses.iter().any(|s| {
                        s.service_id == service.id
                            && matches!(s.provider.as_str(), "quick" | "express")
                            && s.connection != "stopped"
                    })
                {
                    state.account.open_draft(service.id);
                    state.focus = 2;
                } else if provider == "custom" {
                    state.message =
                        "Add your existing tunnel under Custom domain, then select that provider."
                            .into();
                } else {
                    state.focus = 2;
                    state.redirect_after_start = provider == "codewhere-redirect";
                    state.review = Some(ShareReview {
                        analysis: crate::application::analyze(&service, &state.services),
                        primary: service.clone(),
                        routes: config
                            .application_routes
                            .get(&crate::application::configuration_key(&service))
                            .cloned()
                            .unwrap_or_default(),
                        index: 0,
                        manual: None,
                    });
                    state.scroll = 0;
                }
            }
        }
        KeyCode::Char('d') if state.options().get(state.option) == Some(&"Public sharing") => {
            if let Some(id) = state.selected.clone() {
                state.account.open_draft(id);
            }
        }
        KeyCode::Char('x') => {
            if let Some(id) = state.selected.clone() {
                state.message = match sharing.stop(&id) {
                    Ok(()) => "Sharing stopped".into(),
                    Err(e) => format!("{e:#}"),
                };
            }
        }
        KeyCode::Char('o') | KeyCode::Char('c') | KeyCode::Char('O') | KeyCode::Char('C') => {
            let public = matches!(key.code, KeyCode::Char('O' | 'C'));
            let url = if public
                && provider_names(config)
                    .get(state.provider)
                    .is_some_and(|p| p == "codewhere-redirect")
                && state
                    .selected
                    .as_ref()
                    .and_then(|id| state.account.link(id))
                    .is_some()
            {
                state
                    .selected
                    .as_ref()
                    .and_then(|id| state.account.link(id))
                    .map(|s| s.url.clone())
            } else if public {
                statuses
                    .iter()
                    .find(|s| Some(&s.service_id) == state.selected.as_ref())
                    .and_then(|s| s.public_url.clone())
            } else {
                state.current().and_then(|s| s.local_url.clone())
            };
            state.message = match url {
                None => "No URL is available for this listener".into(),
                Some(url) => {
                    let result = if matches!(key.code, KeyCode::Char('o' | 'O')) {
                        open::that_detached(&url).map_err(anyhow::Error::from)
                    } else {
                        (|| -> Result<()> {
                            if state.clipboard.is_none() {
                                state.clipboard = Some(arboard::Clipboard::new()?);
                            }
                            state.clipboard.as_mut().unwrap().set_text(url.clone())?;
                            Ok(())
                        })()
                    };
                    match result {
                        Ok(()) => format!(
                            "{} {url}",
                            if matches!(key.code, KeyCode::Char('o' | 'O')) {
                                "Opened"
                            } else {
                                "Copied"
                            }
                        ),
                        Err(e) => format!("{e}. Address: {url}"),
                    }
                }
            };
        }
        KeyCode::Char('K') => {
            if let Some(service) = state.current() {
                if service.processes.len() == 1 {
                    state.confirmation = service.processes.first().cloned();
                } else {
                    state.message =
                        "Process owner is unknown or shared; termination is unavailable".into();
                }
            }
        }
        _ => {}
    }
    if state.options().get(state.option) == Some(&"Compatibility") && state.analysis.is_none() {
        state.analysis = state
            .current()
            .map(|service| crate::application::analyze(service, &state.services));
    }
    Ok(false)
}
fn begin_share(review: ShareReview, state: &mut State, config: &Config, sharing: &mut Sharing) {
    let app = match ApprovedApplication::new(&review.primary, &state.services, review.routes) {
        Ok(a) => a,
        Err(e) => {
            state.message = format!("{e:#}");
            return;
        }
    };
    let names = provider_names(config);
    let provider = names[state.provider.min(names.len() - 1)].clone();
    let provider = if provider == "codewhere-redirect" {
        "express".into()
    } else {
        provider
    };
    let config = match Config::update(|current| {
        current.application_routes.insert(
            crate::application::configuration_key(&app.primary),
            app.routes.clone(),
        );
        Ok(())
    }) {
        Ok(config) => config,
        Err(error) => {
            state.message = format!("{error:#}");
            return;
        }
    };
    let mut owned = std::mem::take(sharing);
    let (tx, rx) = mpsc::channel();
    state.start_job = Some(rx);
    std::thread::spawn(move || {
        let result = owned
            .start_application(app, &provider, &config)
            .map_err(|e| format!("{e:#}"));
        let _ = tx.send((owned, result));
    });
    state.message = "Starting share…".into();
}
fn provider_names(config: &Config) -> Vec<String> {
    let mut names = vec![
        "express".into(),
        "codewhere-redirect".into(),
        "codewhere-direct".into(),
    ];
    if config.providers.is_empty() {
        names.push("custom".into());
    } else {
        names.extend(config.providers.keys().cloned());
    }
    names
}
fn border(title: &str, focused: bool) -> Block<'_> {
    Block::default()
        .title(if focused {
            format!("{title}◂ ")
        } else {
            title.to_string()
        })
        .borders(Borders::LEFT)
        .border_style(Style::default().fg(if focused {
            CYAN
        } else {
            Color::Rgb(35, 49, 80)
        }))
}
fn render(frame: &mut Frame, state: &State, config: &Config, statuses: &[ShareStatus]) {
    let area = frame.area();
    let color = std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").unwrap_or_default() != "dumb";
    frame.render_widget(
        Block::default().style(if color {
            Style::default().bg(NAVY).fg(TEXT)
        } else {
            Style::default()
        }),
        area,
    );
    if area.width < 40 || area.height < 12 {
        frame.render_widget(
            Paragraph::new("PORTSIDE\nTerminal too small. Use 40×12 or portside scan.\nq exits")
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let rows = Layout::vertical([Constraint::Min(1), Constraint::Length(2)]).split(area);
    let horizontal = area.width >= 80;
    let panes = Layout::default()
        .direction(if horizontal {
            Direction::Horizontal
        } else {
            Direction::Vertical
        })
        .constraints(if horizontal {
            vec![Constraint::Percentage(30), Constraint::Percentage(70)]
        } else {
            vec![Constraint::Percentage(40), Constraint::Percentage(60)]
        })
        .split(rows[0]);
    let sidebar = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(1),
        Constraint::Length(if horizontal { 4 } else { 1 }),
    ])
    .split(panes[0]);
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled(
                " ⠿ PORTSIDE",
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            Line::styled(
                format!(" {} · /{}", FILTERS[state.filter], clean(&state.query)),
                Style::default().fg(MUTED),
            ),
        ]),
        sidebar[0],
    );
    let items: Vec<_> = state
        .visible()
        .iter()
        .map(|s| {
            let shared = statuses
                .iter()
                .any(|t| t.service_id == s.id && t.connection == "connected");
            ListItem::new(vec![
                Line::from(format!(
                    " {} {} :{}",
                    if s.local_url.is_some() {
                        "W"
                    } else if s.classification == "database" {
                        "D"
                    } else {
                        "·"
                    },
                    clean(&s.name),
                    s.address.port()
                )),
                Line::styled(
                    format!(
                        "   {} {}{}",
                        s.protocol,
                        s.status,
                        if shared { " ↗ public" } else { "" }
                    ),
                    Style::default().fg(MUTED),
                ),
            ])
        })
        .collect();
    let mut list = ListState::default().with_selected(state.selected.as_ref().map(|_| state.index));
    frame.render_stateful_widget(
        List::new(items)
            .highlight_symbol("›")
            .highlight_style(Style::default().fg(CYAN).add_modifier(Modifier::BOLD)),
        sidebar[1],
        &mut list,
    );
    frame.render_widget(Paragraph::new(if horizontal {format!(" {}\n Local use needs no account\n a account / offline setup\n Esc returns to ports",state.account.label())}else{format!(" a {}",state.account.label())}).block(border(" Account ",state.focus==3)).style(Style::default().fg(MUTED)),sidebar[2]);
    render_workspace(frame, panes[1], state, config, statuses);
    let message = if let Some(p) = &state.confirmation {
        format!(
            "Terminate {} (PID {})? y confirms · any other key cancels",
            clean(&p.name),
            p.pid
        )
    } else {
        clean(&state.message)
    };
    frame.render_widget(Paragraph::new(vec![Line::styled(message,Style::default().fg(VIOLET)),Line::styled(" Tab focus · ↑↓ select · / search · f filter · s sort · r refresh · a account · q quit",Style::default().fg(MUTED))]),rows[1]);
}
fn render_workspace(
    frame: &mut Frame,
    area: Rect,
    state: &State,
    config: &Config,
    statuses: &[ShareStatus],
) {
    if state.focus == 3 || state.account.modal() {
        frame.render_widget(
            Paragraph::new(clean_lines(&state.account.text()))
                .block(border(" Account & redirects ", true))
                .wrap(Wrap { trim: false })
                .scroll((state.scroll, 0)),
            area,
        );
        return;
    }
    let rows = Layout::vertical([
        Constraint::Length(if area.height < 10 { 2 } else { 5 }),
        Constraint::Min(1),
    ])
    .split(area);
    let header =
        Layout::horizontal([Constraint::Percentage(38), Constraint::Percentage(62)]).split(rows[0]);
    if let Some(service) = state.current() {
        frame.render_widget(
            Paragraph::new(format!(
                "{}\n:{} · {}",
                clean(&service.name),
                service.address.port(),
                service.protocol
            ))
            .style(Style::default().fg(BLUE).add_modifier(Modifier::BOLD))
            .block(border(" Application ", false))
            .wrap(Wrap { trim: false }),
            header[0],
        );
        frame.render_widget(
            Paragraph::new(format!(
                "{}{}\n{}\n{}",
                service.status,
                if state.stale { " · STALE" } else { "" },
                service.classification,
                service
                    .technology
                    .as_deref()
                    .unwrap_or("Technology unknown")
            ))
            .block(border(" Service ", false))
            .wrap(Wrap { trim: false }),
            header[1],
        );
    } else {
        frame.render_widget(
            Paragraph::new(
                "No matching listeners\nClear search or change filter.\nr refreshes discovery",
            )
            .block(border(" Service ", false)),
            rows[0],
        );
    }
    let lower = Layout::horizontal([
        Constraint::Length(if area.width < 55 { 14 } else { 19 }),
        Constraint::Min(1),
    ])
    .split(rows[1]);
    let options = state.options();
    let mut selected = ListState::default().with_selected(Some(state.option));
    frame.render_stateful_widget(
        List::new(
            options
                .iter()
                .map(|s| ListItem::new(*s))
                .collect::<Vec<_>>(),
        )
        .block(border(" Options ", state.focus == 1))
        .highlight_symbol("›")
        .highlight_style(Style::default().fg(CYAN)),
        lower[0],
        &mut selected,
    );
    let text = panel(state, config, statuses);
    frame.render_widget(
        Paragraph::new(clean_lines(&text))
            .wrap(Wrap { trim: false })
            .scroll((state.scroll, 0))
            .block(border(" Settings ", state.focus == 2)),
        lower[1],
    );
}
fn clean_lines(text: &str) -> String {
    text.lines().map(clean).collect::<Vec<_>>().join("\n")
}
fn panel(state: &State, config: &Config, statuses: &[ShareStatus]) -> String {
    if state.install_offer {
        return format!(
            "Install official cloudflared?\ny approves · Esc cancels · PgDown scrolls\n\n{}\n\nDownload from Cloudflare's GitHub release, verify SHA-256, install in Portside's user directory. Existing installations are unchanged.\n\ny approves · any other key cancels",
            crate::cloudflared::TERMS
        );
    }
    if let Some(review) = &state.review {
        if let Some((text, strip)) = &review.manual {
            return format!(
                "Add {} route\n\n/prefix=tcp/127.0.0.1:PORT\n{}\n\nEnter adds · Esc returns\nOnly discovered HTTP services are accepted.\nSource files remain unchanged.",
                if *strip {
                    "strip-prefix"
                } else {
                    "preserve-prefix"
                },
                text
            );
        }

        let mut text = format!(
            "Confirm application services\nSpace approve · Enter Share · Esc cancel\nPgUp/PgDown scroll\n\n[approved] {} → /\n",
            review.primary.id
        );
        for (i, c) in review.analysis.candidates.iter().enumerate() {
            text.push_str(&format!(
                "{} [{}] {}\n  {} · {}\n",
                if i == review.index { "›" } else { " " },
                if review.routes.iter().any(|r| r.service_id == c.service_id) {
                    "approved"
                } else {
                    "local"
                },
                c.service_id,
                c.reason,
                c.role
            ));
        }
        for route in &review.routes {
            text.push_str(&format!(
                "{} → {} ({})\n",
                route.prefix,
                route.service_id,
                if route.strip_prefix {
                    "strip"
                } else {
                    "preserve"
                }
            ));
        }
        for d in &review.analysis.diagnostics {
            text.push_str(&format!("\n{}: {}\n", d.code, d.message));
        }
        text.push_str("\n↑↓ select · Space approve/exclude\nm manual route · M strip-prefix route\nc clear routes (primary only)\nEnter Share · Esc cancel\nAll unchecked services remain local.");
        if let Some((manual, strip)) = &review.manual {
            text.push_str(&format!(
                "\n\nAdd {} route: /prefix=LISTENER_ID\n{}",
                if *strip {
                    "strip-prefix"
                } else {
                    "preserve-prefix"
                },
                manual
            ));
        }
        return text;
    }
    if let Some(form) = &state.form {
        let labels = [
            "Provider name",
            "Tunnel UUID",
            "Hostname you own",
            "Credential file (absolute)",
        ];
        let mut text =
            "Existing Cloudflare tunnel\nTab changes field · Enter saves · Esc cancels\n\n"
                .to_string();
        for (index, label) in labels.iter().enumerate() {
            text.push_str(&format!(
                "{} {label}\n{}\n",
                if index == form.field { "›" } else { " " },
                form.fields[index]
            ));
        }
        return text;
    }
    let Some(service) = state.current() else {
        return "Listening services appear here automatically.\n\nUnknown metadata may require OS permissions.\nNo account or internet connection is required.".into();
    };
    match state.options()[state.option] {
        "Overview" => format!(
            "{}\n{} · {}\nLocal: {}\nHTTP response: {}\nProcess owners: {}\n\nObserved metadata only. Unknown does not mean stopped.",
            service.id,
            service.protocol,
            service.classification,
            service
                .local_url
                .as_deref()
                .unwrap_or("not verified as HTTP"),
            service
                .http_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".into()),
            service.processes.len()
        ),
        "Process" => {
            let mut text = "K terminate (confirmation required)\n\n".to_string();
            for p in &service.processes {
                text.push_str(&format!(
                    "{} · PID {}\nExecutable: {}\nProject: {}\nCommand: {}\nUptime: {}s\n\n",
                    p.name,
                    p.pid,
                    p.executable
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    p.project_directory
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    p.command.join(" "),
                    p.uptime_seconds
                ));
            }
            if service.processes.is_empty() {
                text.push_str("Owner unavailable; OS permissions may hide it.");
            }
            text
        }
        "Resources" => service
            .processes
            .iter()
            .map(|p| {
                format!(
                    "{} · PID {}\nCPU: {}\nMemory: {:.1} MiB\nUptime: {}s\n",
                    p.name,
                    p.pid,
                    p.cpu_percent
                        .map(|n| format!("{n:.1}% (100% = one core)"))
                        .unwrap_or_else(|| "awaiting second sample".into()),
                    p.memory_bytes as f64 / 1048576.,
                    p.uptime_seconds
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "Connections" => {
            let mut text="Observed TCP connections for the owning processes\nThese may belong to other listeners in the same process.\n\n".to_string();
            for c in &service.connections {
                text.push_str(&format!("{} → {} · {}\n", c.local, c.remote, c.state));
            }
            if service.connections.is_empty() {
                text.push_str("No visible connections in this snapshot.");
            }
            text
        }
        "Local access" => format!(
            "{}\n\no open browser\nc copy address\n\nHeadless environments can use portside inspect to retrieve the address.",
            service.local_url.as_deref().unwrap_or("unknown")
        ),
        "Compatibility" => {
            let Some(analysis) = &state.analysis else {
                return "Select this option or press r to analyze compatibility.".into();
            };
            let mut text = format!(
                "Project frameworks: {}\n{} files examined (bounded scan).\nSource files are unchanged.\n\n",
                analysis.frameworks.join(", "),
                analysis.files_examined
            );
            for d in &analysis.diagnostics {
                text.push_str(&format!("{}: {}\n\n", d.code, d.message));
            }
            text.push_str("Express: up to 200 in-flight requests; no SSE. Native framework routing is preferred. Direct Codewhere Link stays disabled until isolation is verified.");
            text
        }
        "Sharing logs" => statuses
            .iter()
            .find(|s| s.service_id == service.id)
            .map(|s| s.logs.join("\n"))
            .unwrap_or_else(|| {
                "No share started in this session. Logs appear here when sharing begins.".into()
            }),
        "Public sharing" => {
            let names = provider_names(config);
            let provider = &names[state.provider.min(names.len() - 1)];
            let mut text = String::new();
            if let Some(link) = state.account.link(&service.id) {
                text.push_str(&format!(
                    "Development redirect target (not commissioned):\n{} · {}\nExpires at {} (server enforced)\n",
                    link.url, link.status, link.expires_at
                ));
            }
            if let Some(share) = statuses.iter().find(|s| s.service_id == service.id) {
                text.push_str(&format!(
                    "{}\n{} · public check: {}\n{}\nC Copy Link · O Open · x Stop local tunnel (redirect remains)\n\n",
                    share
                        .public_url
                        .as_deref()
                        .unwrap_or("Waiting for public URL"),
                    share.connection,
                    match share.public_reachable {
                        Some(true) => "passed",
                        Some(false) => "failed",
                        None => "pending",
                    },
                    share.error.as_deref().unwrap_or("")
                ));
            }
            text.push_str(&format!("Runs on this device. Keep it online.\nSelected: {provider}\np change · S confirm services and Share · d attach redirect\n\nExpress — Recommended\nFree temporary link, powered by Cloudflare.\nNo account or domain required.\n\nCodewhere Redirect — optional account (development only)\nDirect Codewhere Link — disabled\nCustom Domain — your infrastructure, no account\n\nExpress/custom: no Codewhere expiry or quota."));
            text
        }
        "Custom domain" => format!(
            "Use your existing Cloudflare tunnel\n\nn add / replace a provider\nThen select it under Public sharing.\n\nDNS must point to the tunnel. To create the route explicitly:\nportside provider route-dns NAME\n\n{} configured provider(s). Credentials stay in your own cloudflared files.\nThis is live tunnelling, not deployment.",
            config.providers.len()
        ),
        _ => String::new(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn service(id: &str, port: u16) -> Service {
        Service {
            id: id.into(),
            address: format!("127.0.0.1:{port}").parse().unwrap(),
            protocol: "tcp".into(),
            processes: vec![],
            owner_pids: vec![],
            name: "Example app".into(),
            technology: None,
            classification: "website".into(),
            local_url: Some(format!("http://127.0.0.1:{port}")),
            http_status: Some(200),
            status: "listening".into(),
            connections: vec![],
        }
    }
    #[test]
    fn refresh_preserves_selection_and_handles_removal() {
        let mut state = State {
            services: vec![service("a", 1), service("b", 2)],
            ..State::default()
        };
        state.reconcile();
        state.move_selection(1);
        state.services.insert(0, service("c", 3));
        state.reconcile();
        assert_eq!(state.selected.as_deref(), Some("b"));
        state.services.retain(|s| s.id != "b");
        state.reconcile();
        assert!(state.current().is_some());
        state.query = "no match".into();
        state.reconcile();
        assert!(state.current().is_none());
    }
    #[test]
    fn sharing_review_does_not_implicitly_approve_related_services() {
        let mut state = State {
            services: vec![service("front", 3000), service("api", 5000)],
            option: 5,
            ..State::default()
        };
        state.reconcile();
        state.option = 5;
        let mut config = Config::default();
        let mut sharing = Sharing::default();
        let (tx, _) = mpsc::sync_channel(1);
        handle_key(
            KeyEvent::new(KeyCode::Char('S'), KeyModifiers::NONE),
            &mut state,
            &mut config,
            &mut sharing,
            &[],
            &tx,
        )
        .unwrap();
        assert!(state.review.as_ref().unwrap().routes.is_empty());
        assert!(sharing.statuses().is_empty());
        state
            .review
            .as_mut()
            .unwrap()
            .analysis
            .candidates
            .push(crate::application::Candidate {
                service_id: "api".into(),
                name: "API".into(),
                reason: "same project".into(),
                role: "API".into(),
                eligible: true,
                suggested_prefix: Some("/api".into()),
            });
        handle_key(
            KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
            &mut state,
            &mut config,
            &mut sharing,
            &[],
            &tx,
        )
        .unwrap();
        assert_eq!(state.review.as_ref().unwrap().routes[0].service_id, "api");
        assert!(sharing.statuses().is_empty());
        handle_key(
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &mut state,
            &mut config,
            &mut sharing,
            &[],
            &tx,
        )
        .unwrap();
        assert!(state.review.is_none());
        assert!(sharing.statuses().is_empty());
        handle_key(
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE),
            &mut state,
            &mut config,
            &mut sharing,
            &[],
            &tx,
        )
        .unwrap();
        assert_eq!(state.provider, 1);
        handle_key(
            KeyEvent::new(KeyCode::Char('S'), KeyModifiers::NONE),
            &mut state,
            &mut config,
            &mut sharing,
            &[],
            &tx,
        )
        .unwrap();
        assert!(state.review.is_none());
        assert_eq!(state.focus, 3);
    }
    #[test]
    fn renders_terminal_sizes_and_keyboard_navigation() {
        let mut state = State {
            services: vec![service("a", 1234)],
            ..State::default()
        };
        state.reconcile();
        let config = Config::default();
        for (w, h) in [(20, 8), (40, 12), (80, 24), (120, 40), (160, 50)] {
            let backend = ratatui::backend::TestBackend::new(w, h);
            let mut terminal = ratatui::Terminal::new(backend).unwrap();
            terminal.draw(|f| render(f, &state, &config, &[])).unwrap();
            let buffer = terminal.backend().buffer();
            let content: String = buffer.content.iter().map(|c| c.symbol()).collect();
            assert!(content.contains("PORTSIDE"));
        }
        let (tx, _) = mpsc::sync_channel(1);
        let mut config = config;
        let mut sharing = Sharing::default();
        handle_key(
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &mut state,
            &mut config,
            &mut sharing,
            &[],
            &tx,
        )
        .unwrap();
        assert_eq!(state.focus, 1);
        handle_key(
            KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
            &mut state,
            &mut config,
            &mut sharing,
            &[],
            &tx,
        )
        .unwrap();
        assert_eq!(state.option, 1);
    }
}
