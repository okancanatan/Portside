use crate::application::{ApprovedApplication, Route};
use anyhow::Result;
use axum::{
    Router,
    body::{Body, HttpBody},
    extract::{
        FromRequestParts, State,
        ws::{Message, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message as UpstreamMessage, client::IntoClientRequest},
};

#[derive(Clone)]
struct ContextData {
    app: ApprovedApplication,
    client: reqwest::Client,
    permits: Arc<Semaphore>,
    logs: Arc<Mutex<VecDeque<String>>>,
    marker: String,
    runtime: String,
    binding_error: Arc<Mutex<Option<String>>>,
}
pub struct Proxy {
    pub address: SocketAddr,
    pub health_path: String,
    pub marker: String,
    logs: Arc<Mutex<VecDeque<String>>>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
    binding_error: Arc<Mutex<Option<String>>>,
    monitor_stop: Arc<AtomicBool>,
    monitor: Option<thread::JoinHandle<()>>,
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.monitor_stop.store(true, Ordering::Relaxed);
        if let Some(monitor) = self.monitor.take() {
            let _ = monitor.join();
        }
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
impl Proxy {
    pub fn start(app: ApprovedApplication) -> Result<Self> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let mut random = [0u8; 32];
        getrandom::fill(&mut random)
            .map_err(|e| anyhow::anyhow!("Cannot generate health-check secret: {e}"))?;
        let marker = random
            .iter()
            .map(|n| format!("{n:02x}"))
            .collect::<String>();
        let health_path = format!("/.portside/health/{marker}");
        let logs = Arc::new(Mutex::new(VecDeque::new()));
        let binding_error = Arc::new(Mutex::new(None));
        let runtime_error = binding_error.clone();
        let monitor_stop = Arc::new(AtomicBool::new(false));
        let monitor_flag = monitor_stop.clone();
        let monitored_app = app.clone();
        let monitor_error = binding_error.clone();
        let monitor = thread::spawn(move || {
            if monitored_app
                .services
                .values()
                .all(|s| s.owner_pids.is_empty())
            {
                return;
            }
            let mut discovery = match crate::discovery::Discovery::new() {
                Ok(d) => d,
                Err(e) => {
                    *monitor_error.lock().unwrap() = Some(format!("Local discovery failed: {e}"));
                    return;
                }
            };
            while !monitor_flag.load(Ordering::Relaxed) {
                for _ in 0..12 {
                    if monitor_flag.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
                let result = discovery
                    .scan_unprobed()
                    .and_then(|s| monitored_app.verify_identity(&s));
                if let Err(error) = result {
                    *monitor_error.lock().unwrap() = Some(format!("{error:#}"));
                    return;
                }
            }
        });
        let (stop, rx) = oneshot::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let thread_logs = logs.clone();
        let thread_marker = marker.clone();
        let thread = thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.to_string()));
                    return;
                }
            };
            runtime.block_on(async move {
                let result = (|| -> Result<_> {
                    let client = reqwest::Client::builder()
                        .no_proxy()
                        .redirect(reqwest::redirect::Policy::none())
                        .connect_timeout(Duration::from_secs(3))
                        .build()?;
                    let runtime = browser_runtime(&app);
                    let context = ContextData {
                        app,
                        client,
                        permits: Arc::new(Semaphore::new(128)),
                        logs: thread_logs,
                        marker: thread_marker,
                        runtime,
                        binding_error: runtime_error,
                    };
                    let listener = tokio::net::TcpListener::from_std(listener)?;
                    Ok((listener, context))
                })();
                match result {
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("{e:#}")));
                    }
                    Ok((listener, context)) => {
                        let router = Router::new().fallback(any(forward)).with_state(context);
                        let _ = ready_tx.send(Ok(()));
                        tokio::select! {_=axum::serve(listener,router)=>{},_=rx=>{}}
                    }
                }
            });
            runtime.shutdown_timeout(Duration::from_secs(1));
        });
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok(Self {
                address,
                health_path,
                marker,
                logs,
                stop: Some(stop),
                thread: Some(thread),
                binding_error,
                monitor_stop,
                monitor: Some(monitor),
            }),
            other => {
                monitor_stop.store(true, Ordering::Relaxed);
                let _ = monitor.join();
                let _ = stop.send(());
                let _ = thread.join();
                anyhow::bail!("Local application proxy could not start: {other:?}");
            }
        }
    }
    pub fn binding_error(&self) -> Option<String> {
        self.binding_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub fn logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}
fn log(context: &ContextData, message: &str) {
    let mut logs = context.logs.lock().unwrap_or_else(|p| p.into_inner());
    if logs.len() == 128 {
        logs.pop_front();
    }
    logs.push_back(message.into());
}
fn matches_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|s| s.starts_with('/'))
}
fn route<'a>(
    app: &'a ApprovedApplication,
    path: &str,
) -> (&'a crate::discovery::Service, Option<&'a Route>) {
    if let Some(route) = app.routes.iter().find(|r| matches_prefix(path, &r.prefix)) {
        (&app.services[&route.service_id], Some(route))
    } else {
        (&app.primary, None)
    }
}
fn public_path(path: &str, route: Option<&Route>) -> Option<String> {
    match route {
        None => Some(path.into()),
        Some(r) if r.strip_prefix => Some(format!(
            "{}{}",
            r.prefix,
            if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{path}")
            }
        )),
        Some(r) if matches_prefix(path, &r.prefix) => Some(path.into()),
        _ => None,
    }
}
fn strip_headers(headers: &mut HeaderMap) {
    let connection = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    for token in connection.split(',') {
        headers.remove(token.trim());
    }
    let names: Vec<_> = headers
        .keys()
        .filter(|name| {
            let n = name.as_str();
            matches!(
                n,
                "connection"
                    | "keep-alive"
                    | "proxy-authorization"
                    | "proxy-authenticate"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "forwarded"
                    | "cf-access-jwt-assertion"
            ) || n.starts_with("x-forwarded-")
                || n.starts_with("x-codewhere-")
                || n.starts_with("x-portside-")
        })
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
}
async fn forward(State(context): State<ContextData>, request: Request<Body>) -> Response {
    if let Some(error) = context
        .binding_error
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return (StatusCode::SERVICE_UNAVAILABLE, error).into_response();
    }
    let path = request.uri().path();
    if path == format!("/.portside/health/{}", context.marker)
        && matches!(request.method().as_str(), "GET" | "HEAD")
    {
        return (
            [(header::CACHE_CONTROL, "no-store")],
            context.marker.clone(),
        )
            .into_response();
    }
    if path == "/.portside/runtime.js" && request.method() == "GET" {
        return (
            [
                (
                    header::CONTENT_TYPE,
                    "application/javascript; charset=utf-8",
                ),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            context.runtime.clone(),
        )
            .into_response();
    }
    if path.starts_with("/.portside/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if request.method() == "CONNECT" || request.uri().authority().is_some() {
        return (
            StatusCode::BAD_REQUEST,
            "Forward-proxy requests are not supported",
        )
            .into_response();
    }
    let permit = match context.permits.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "Local preview connection limit reached",
            )
                .into_response();
        }
    };
    let (service, mapping) = route(&context.app, path);
    let upstream_path = if let Some(mapping) = mapping.filter(|r| r.strip_prefix) {
        path.strip_prefix(&mapping.prefix)
            .filter(|p| !p.is_empty())
            .unwrap_or("/")
    } else {
        path
    };
    let Some(base) = service.local_url.as_deref() else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let mut url = match reqwest::Url::parse(base) {
        Ok(u) => u,
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    url.set_path(upstream_path);
    url.set_query(request.uri().query());
    let public_host = request
        .headers()
        .get(header::HOST)
        .and_then(|s| s.to_str().ok())
        .unwrap_or("")
        .to_string();
    let is_websocket = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let (mut parts, body) = request.into_parts();
    if is_websocket {
        let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
            Ok(u) => u,
            Err(e) => return e.into_response(),
        };
        let mut ws_url = url.clone();
        let _ = ws_url.set_scheme("ws");
        let mut upstream = match ws_url.as_str().into_client_request() {
            Ok(r) => r,
            Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
        };
        let mut headers = parts.headers.clone();
        strip_headers(&mut headers);
        for (name, value) in &headers {
            if !matches!(
                name.as_str(),
                "host"
                    | "sec-websocket-key"
                    | "sec-websocket-version"
                    | "content-length"
                    | "accept-encoding"
            ) {
                upstream.headers_mut().append(name, value.clone());
            }
        }
        translate_origin(upstream.headers_mut(), &public_host, base);
        let connected = tokio::time::timeout(
            Duration::from_secs(10),
            connect_async_with_config(
                upstream,
                Some(
                    tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
                        .max_message_size(Some(2 * 1024 * 1024))
                        .max_frame_size(Some(256 * 1024)),
                ),
                false,
            ),
        )
        .await;
        let (upstream, response) = match connected {
            Ok(Ok(c)) => c,
            _ => {
                log(
                    &context,
                    "WebSocket upstream handshake failed; check route and framework origin settings",
                );
                return (
                    StatusCode::BAD_GATEWAY,
                    "WebSocket upstream handshake failed",
                )
                    .into_response();
            }
        };
        let mut upgrade = upgrade
            .max_message_size(2 * 1024 * 1024)
            .max_frame_size(256 * 1024);
        if let Some(protocol) = response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
        {
            upgrade = upgrade.protocols([protocol.to_string()]);
        }
        return upgrade
            .on_upgrade(move |socket| async move {
                let _permit = permit;
                let (mut browser_sink, mut browser_stream) = socket.split();
                let (mut upstream_sink, mut upstream_stream) = upstream.split();
                let outgoing = async {
                    while let Some(Ok(message)) = browser_stream.next().await {
                        let converted = match message {
                            Message::Text(s) => UpstreamMessage::Text(s.to_string().into()),
                            Message::Binary(b) => UpstreamMessage::Binary(b),
                            Message::Ping(b) => UpstreamMessage::Ping(b),
                            Message::Pong(b) => UpstreamMessage::Pong(b),
                            Message::Close(_) => UpstreamMessage::Close(None),
                        };
                        if upstream_sink.send(converted).await.is_err() {
                            break;
                        }
                    }
                };
                let incoming = async {
                    while let Some(Ok(message)) = upstream_stream.next().await {
                        let converted = match message {
                            UpstreamMessage::Text(s) => Message::Text(s.to_string().into()),
                            UpstreamMessage::Binary(b) => Message::Binary(b),
                            UpstreamMessage::Ping(b) => Message::Ping(b),
                            UpstreamMessage::Pong(b) => Message::Pong(b),
                            UpstreamMessage::Close(_) => Message::Close(None),
                            _ => continue,
                        };
                        if browser_sink.send(converted).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::select! {_=outgoing=>{},_=incoming=>{}}
            })
            .into_response();
    }
    let method = parts.method.clone();
    let mut headers = parts.headers;
    strip_headers(&mut headers);
    headers.remove(header::HOST);
    headers.remove(header::ACCEPT_ENCODING);
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    translate_origin(&mut headers, &public_host, base);
    let request = context
        .client
        .request(method.clone(), url.clone())
        .headers(headers);
    let request = if body.is_end_stream() {
        request
    } else {
        request.body(reqwest::Body::wrap_stream(body.into_data_stream()))
    };
    let response = match tokio::time::timeout(Duration::from_secs(30), request.send()).await {
        Ok(Ok(response)) => response,
        _ => {
            log(
                &context,
                "Upstream HTTP request failed or timed out; check the approved service",
            );
            return (
                StatusCode::BAD_GATEWAY,
                "Approved local service is unavailable",
            )
                .into_response();
        }
    };
    let status = response.status();
    let mut headers = response.headers().clone();
    strip_headers(&mut headers);
    if let Some(location) = headers.get(header::LOCATION).and_then(|v| v.to_str().ok())
        && let Ok(location) = url.join(location)
    {
        if let Some((service_id, _)) = context.app.services.iter().find(|(_, s)| {
            s.local_url.as_ref().is_some_and(|base| {
                reqwest::Url::parse(base)
                    .ok()
                    .is_some_and(|u| u.origin() == location.origin())
            })
        }) {
            let mapping = context
                .app
                .routes
                .iter()
                .find(|r| &r.service_id == service_id);
            if let Some(mut path) = public_path(location.path(), mapping) {
                if let Some(query) = location.query() {
                    path.push('?');
                    path.push_str(query);
                }
                if let Some(fragment) = location.fragment() {
                    path.push('#');
                    path.push_str(fragment);
                }
                if let Ok(value) = HeaderValue::from_str(&path) {
                    headers.insert(header::LOCATION, value);
                }
            } else {
                return (StatusCode::BAD_GATEWAY,"Local redirect is outside its approved route; use a strip-prefix route or adjust application base paths").into_response();
            }
        } else if is_loopback_url(&location) {
            return (StatusCode::BAD_GATEWAY,"Application redirects to an unapproved localhost service; approve a route before sharing it").into_response();
        }
    }
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .cloned()
        .collect();
    if !cookies.is_empty() {
        headers.remove(header::SET_COOKIE);
        for cookie in cookies {
            if let Ok(value) = cookie.to_str() {
                let parts: Vec<_> = value
                    .split(';')
                    .filter(|part| {
                        let Some((key, value)) = part.trim().split_once('=') else {
                            return true;
                        };
                        !(key.eq_ignore_ascii_case("domain")
                            && (value
                                .trim_start_matches('.')
                                .eq_ignore_ascii_case("localhost")
                                || Some(value.trim_start_matches('.')) == url.host_str()))
                    })
                    .collect();
                if let Ok(value) = HeaderValue::from_str(&parts.join(";")) {
                    headers.append(header::SET_COOKIE, value);
                }
            } else {
                headers.append(header::SET_COOKIE, cookie);
            }
        }
    }
    let html = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    let inject = html
        && method != "HEAD"
        && status.is_success()
        && (!context.app.routes.is_empty() || !context.app.analysis.local_endpoints.is_empty());
    let body = if inject
        && !headers.contains_key(header::CONTENT_SECURITY_POLICY)
        && !headers.contains_key(header::CONTENT_ENCODING)
    {
        let mut stream = response.bytes_stream();
        let mut bytes = vec![];
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                return StatusCode::BAD_GATEWAY.into_response();
            };
            if bytes.len() + chunk.len() > 2 * 1024 * 1024 {
                return (StatusCode::BAD_GATEWAY,"HTML exceeds adapter buffer limit; use native app routing or share without extra routes").into_response();
            }
            bytes.extend_from_slice(&chunk);
        }
        if let Ok(mut text) = String::from_utf8(bytes.clone()) {
            // A meta CSP also remains authoritative: do not move injected code ahead of it.
            if !text
                .to_ascii_lowercase()
                .contains("content-security-policy")
            {
                let injected = std::cell::Cell::new(false);
                let adapted = lol_html::rewrite_str(
                    &text,
                    lol_html::RewriteStrSettings {
                        element_content_handlers: vec![lol_html::element!("head", |element| {
                            if !injected.replace(true) {
                                element.prepend(
                                    "<script src=\"/.portside/runtime.js\"></script>",
                                    lol_html::html_content::ContentType::Html,
                                );
                            }
                            Ok(())
                        })],
                        ..Default::default()
                    },
                );
                match adapted {
                    Ok(adapted) => text = adapted,
                    Err(_) => log(
                        &context,
                        "HTML adapter could not parse this response; source response preserved",
                    ),
                }
                if !injected.get() {
                    log(
                        &context,
                        "HTML has no head element; localhost browser adapter was not injected",
                    );
                }
                headers.remove(header::CONTENT_LENGTH);
                headers.remove(header::ETAG);
                headers.remove("content-md5");
                Body::from(text)
            } else {
                log(
                    &context,
                    "Meta CSP preserved; localhost browser adapter was not injected",
                );
                Body::from(bytes)
            }
        } else {
            log(
                &context,
                "Non-UTF8 HTML preserved; localhost browser adapter was not injected",
            );
            Body::from(bytes)
        }
    } else {
        if inject {
            log(
                &context,
                "CSP or encoded HTML prevented localhost adapter injection; use framework-native endpoint configuration",
            );
        }
        let stream = response.bytes_stream().map(move |chunk| {
            let _ = &permit;
            chunk
        });
        Body::from_stream(stream)
    };
    let mut result = Response::new(body);
    *result.status_mut() = status;
    *result.headers_mut() = headers;
    result
}
fn translate_origin(headers: &mut HeaderMap, public_host: &str, base: &str) {
    if let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| reqwest::Url::parse(v).ok())
        && origin.authority() == public_host
        && let Ok(value) = HeaderValue::from_str(base)
    {
        headers.insert(header::ORIGIN, value);
    }
}
fn is_loopback_url(url: &reqwest::Url) -> bool {
    url.host_str().is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}
fn browser_runtime(app: &ApprovedApplication) -> String {
    let mut mappings = vec![];
    for (id, service) in &app.services {
        let prefix = app.routes.iter().find(|r| &r.service_id == id);
        let port = service.address.port();
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            mappings.push(serde_json::json!({"host":host,"port":port.to_string(),"prefix":prefix.map(|r|r.prefix.as_str()).unwrap_or(""),"strip":prefix.is_some_and(|r|r.strip_prefix)}));
        }
    }
    format!(
        "(()=>{{'use strict';const mappings={};{} }})();",
        serde_json::to_string(&mappings).unwrap(),
        include_str!("runtime.js")
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_only_segment_boundaries() {
        assert!(matches_prefix("/api/foo", "/api"));
        assert!(!matches_prefix("/apix", "/api"));
    }
    #[test]
    fn strips_connection_nominated_headers() {
        let mut h = HeaderMap::new();
        h.insert(
            "connection",
            HeaderValue::from_static("x-private, keep-alive"),
        );
        h.insert("x-private", HeaderValue::from_static("secret"));
        h.insert("x-codewhere-token", HeaderValue::from_static("secret"));
        h.insert(
            "authorization",
            HeaderValue::from_static("Bearer application-token"),
        );
        strip_headers(&mut h);
        assert!(!h.contains_key("x-private"));
        assert!(!h.contains_key("x-codewhere-token"));
        assert!(h.contains_key("authorization"));
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::atomic::{AtomicBool, Ordering},
    };
    struct Fixture {
        address: SocketAddr,
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }
    impl Fixture {
        fn new(html: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            let thread = thread::spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            thread::spawn(move || {
                                stream
                                    .set_read_timeout(Some(Duration::from_secs(2)))
                                    .unwrap();
                                let mut peek = [0; 8192];
                                let n = loop {
                                    match stream.peek(&mut peek) {
                                        Ok(n) if peek[..n].windows(4).any(|w| w == b"\r\n\r\n") => {
                                            break n;
                                        }
                                        Ok(0) | Err(_) => return,
                                        _ => thread::sleep(Duration::from_millis(2)),
                                    }
                                };
                                let text = String::from_utf8_lossy(&peek[..n]).to_string();
                                if text.to_ascii_lowercase().contains("upgrade: websocket") {
                                    let mut socket =
                                        tokio_tungstenite::tungstenite::accept(stream).unwrap();
                                    if let Ok(message) = socket.read() {
                                        let _ = socket.send(message);
                                    }
                                    return;
                                }
                                let end = text.find("\r\n\r\n").unwrap() + 4;
                                let mut bytes = vec![0; end];
                                if stream.read_exact(&mut bytes).is_err() {
                                    return;
                                }
                                let path = text.split_whitespace().nth(1).unwrap_or("/");
                                let response = if path == "/redirect" {
                                    format!(
                                        "HTTP/1.1 302 Found\r\nLocation: http://{address}/destination\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    )
                                } else {
                                    let body = if html {
                                        format!("<html><head></head><body>{path}</body></html>")
                                    } else {
                                        text.clone()
                                    };
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        if html { "text/html" } else { "text/plain" },
                                        body.len(),
                                        body
                                    )
                                };
                                let _ = stream.write_all(response.as_bytes());
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                address,
                stop,
                thread: Some(thread),
            }
        }
        fn service(&self, id: &str) -> crate::discovery::Service {
            crate::discovery::Service {
                id: id.into(),
                address: self.address,
                protocol: "tcp".into(),
                processes: vec![],
                owner_pids: vec![],
                name: id.into(),
                technology: None,
                classification: "website".into(),
                local_url: Some(format!("http://{}", self.address)),
                http_status: Some(200),
                status: "listening".into(),
                connections: vec![],
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = self.thread.take().unwrap().join();
        }
    }
    #[test]
    fn routes_headers_redirects_health_and_shutdown() {
        let front = Fixture::new(true);
        let api = Fixture::new(false);
        let primary = front.service("front");
        let backend = api.service("api");
        let app = ApprovedApplication::new(
            &primary,
            &[primary.clone(), backend],
            vec![Route {
                prefix: "/api".into(),
                service_id: "api".into(),
                strip_prefix: true,
            }],
        )
        .unwrap();
        let proxy = Proxy::start(app).unwrap();
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://{}", proxy.address);
        let html = client.get(&base).send().unwrap().text().unwrap();
        assert!(html.contains("/.portside/runtime.js"));
        let response = client
            .get(format!("{base}/api/status?x=1"))
            .header("x-codewhere-token", "never-forward")
            .header("authorization", "Bearer app-session")
            .header("connection", "x-private")
            .header("x-private", "never-forward")
            .send()
            .unwrap()
            .text()
            .unwrap();
        assert!(response.starts_with("GET /status?x=1 HTTP/1.1"));
        assert!(response.contains("Bearer app-session"));
        assert!(!response.contains("never-forward"));
        assert!(
            client
                .get(format!("{base}/apix"))
                .send()
                .unwrap()
                .text()
                .unwrap()
                .contains("<body>/apix</body>")
        );
        let response = client.get(format!("{base}/api/redirect")).send().unwrap();
        assert_eq!(response.headers()["location"], "/api/destination");
        assert_eq!(
            client
                .get(format!("{base}{}", proxy.health_path))
                .send()
                .unwrap()
                .text()
                .unwrap(),
            proxy.marker
        );
        let address = proxy.address;
        drop(proxy);
        assert!(TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err());
    }
    #[test]
    fn stops_routing_when_an_observed_listener_disappears() {
        let fixture = Fixture::new(true);
        let mut discovery = crate::discovery::Discovery::new().unwrap();
        let services = discovery.scan().unwrap();
        let primary = services
            .iter()
            .find(|s| s.address == fixture.address && s.protocol == "tcp")
            .unwrap();
        let app = ApprovedApplication::new(primary, &services, vec![]).unwrap();
        let proxy = Proxy::start(app).unwrap();
        drop(fixture);
        let deadline = std::time::Instant::now() + Duration::from_secs(7);
        while proxy.binding_error().is_none() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(proxy.binding_error().is_some());
        let response = reqwest::blocking::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{}", proxy.address))
            .send()
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    #[test]
    fn proxies_websocket_bidirectionally() {
        let front = Fixture::new(true);
        let backend = Fixture::new(false);
        let primary = front.service("front");
        let app = ApprovedApplication::new(
            &primary,
            &[primary.clone(), backend.service("socket")],
            vec![Route {
                prefix: "/events".into(),
                service_id: "socket".into(),
                strip_prefix: true,
            }],
        )
        .unwrap();
        let proxy = Proxy::start(app).unwrap();
        let (mut socket, _) =
            tokio_tungstenite::tungstenite::connect(format!("ws://{}/events", proxy.address))
                .unwrap();
        socket.send(UpstreamMessage::Text("hello".into())).unwrap();
        assert_eq!(
            socket.read().unwrap(),
            UpstreamMessage::Text("hello".into())
        );
        let _ = socket.close(None);
    }
}
