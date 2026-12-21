use crate::{config::Config, discovery::Discovery, sharing::Sharing};
use anyhow::Result;
use serde_json::{Value, json};
use std::io::{BufRead, Read, Write};

pub fn run(allow_sharing: bool) -> Result<()> {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut output = std::io::stdout().lock();
    let mut discovery = Discovery::new()?;
    let mut sharing = Sharing::default();
    let mut initialized = false;
    loop {
        let mut bytes = Vec::new();
        let count = input
            .by_ref()
            .take(1024 * 1024 + 1)
            .read_until(b'\n', &mut bytes)?;
        if count == 0 {
            break;
        }
        if bytes.len() > 1024 * 1024 {
            anyhow::bail!("MCP message exceeds 1 MiB");
        }
        let response = match serde_json::from_slice::<Value>(&bytes) {
            Err(_) => Some(error(Value::Null, -32700, "Parse error")),
            Ok(request) => dispatch(
                &request,
                allow_sharing,
                &mut initialized,
                &mut discovery,
                &mut sharing,
            ),
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut output, &response)?;
            writeln!(output)?;
            output.flush()?;
        }
    }
    Ok(())
}
fn error(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
fn tools(allow_sharing: bool) -> Vec<Value> {
    let id_schema = json!({"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false});
    let mut tools = vec![
        json!({"name":"discover_ports","description":"Discover local TCP listeners and bound UDP sockets. Unavailable metadata is null. Sends bounded HTTP HEAD probes to local TCP listeners.","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true}}),
        json!({"name":"analyze_application","description":"Propose related services and report compatibility concerns without publishing or approving them","inputSchema":id_schema,"annotations":{"readOnlyHint":true}}),
        json!({"name":"inspect_service","description":"Inspect an exact listener ID from discover_ports","inputSchema":id_schema,"annotations":{"readOnlyHint":true}}),
        json!({"name":"sharing_status","description":"Get tunnels owned by this MCP server process","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true}}),
        json!({"name":"providers","description":"Inspect local cloudflared installation and configured independent providers","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true}}),
    ];
    tools.push(json!({"name":"codewhere_profile","description":"Read the optional OS-stored Codewhere account session; production integration remains gated","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true}}));
    tools.push(json!({"name":"list_redirects","description":"List the signed-in account's Codewhere redirect records, not local tunnels","inputSchema":{"type":"object","properties":{},"additionalProperties":false},"annotations":{"readOnlyHint":true}}));
    if allow_sharing {
        tools.push(json!({"name":"start_sharing","description":"Publish a verified local HTTP website until stopped or this MCP server exits; exposes the application to the internet","inputSchema":{"type":"object","properties":{"id":{"type":"string"},"provider":{"type":"string","default":"express"},"routes":{"type":"array","items":{"type":"object","properties":{"prefix":{"type":"string"},"service_id":{"type":"string"},"strip_prefix":{"type":"boolean"}},"required":["prefix","service_id"],"additionalProperties":false}},"approved_services":{"type":"array","items":{"type":"string"}}},"required":["id","approved_services"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":true,"openWorldHint":true}}));
        tools.push(json!({"name":"stop_sharing","description":"Stop a tunnel owned by this MCP server","inputSchema":id_schema,"annotations":{"readOnlyHint":false,"destructiveHint":true}}));
        for (name, description, properties, required) in [
            (
                "create_redirect",
                "Create only a Codewhere redirect to an existing Express URL; does not restart or publish a local service",
                json!({"slug":{"type":"string"},"destination":{"type":"string"},"key":{"type":"string"}}),
                json!(["slug", "destination", "key"]),
            ),
            (
                "update_redirect",
                "Update an existing redirect destination without renewing its expiry or restarting a tunnel",
                json!({"id":{"type":"string"},"destination":{"type":"string"}}),
                json!(["id", "destination"]),
            ),
            (
                "extend_redirect",
                "Explicitly renew a Codewhere link for 72 hours; reuse the same request key on retry",
                json!({"id":{"type":"string"},"key":{"type":"string"}}),
                json!(["id", "key"]),
            ),
            (
                "revoke_redirect",
                "Revoke only the Codewhere link; does not stop Express",
                json!({"id":{"type":"string"}}),
                json!(["id"]),
            ),
        ] {
            tools.push(json!({"name":name,"description":description,"inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":true,"openWorldHint":true}}));
        }
    }
    tools
}
fn dispatch(
    request: &Value,
    allow: bool,
    initialized: &mut bool,
    discovery: &mut Discovery,
    sharing: &mut Sharing,
) -> Option<Value> {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    if !request.is_object()
        || request["jsonrpc"] != "2.0"
        || !request["method"].is_string()
        || request
            .get("id")
            .is_some_and(|v| !v.is_string() && !v.is_number() && !v.is_null())
    {
        return Some(error(Value::Null, -32600, "Invalid Request"));
    }
    // Notifications never receive responses, including unknown notifications.
    request.get("id")?;
    let method = request["method"].as_str().unwrap();
    let result = match method {
        "initialize" => {
            *initialized = true;
            let requested = request["params"]["protocolVersion"].as_str().unwrap_or("");
            let version = if ["2024-11-05", "2025-03-26", "2025-06-18"].contains(&requested) {
                requested
            } else {
                "2025-06-18"
            };
            json!({"protocolVersion":version,"capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"portside","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        _ if !*initialized => return Some(error(id, -32000, "Initialize first")),
        "tools/list" => json!({"tools":tools(allow)}),
        "tools/call" => {
            let name = request["params"]["name"].as_str().unwrap_or("");
            let arguments = request["params"]
                .get("arguments")
                .cloned()
                .unwrap_or(json!({}));
            if !tools(allow).iter().any(|t| t["name"] == name) {
                return Some(error(id, -32602, "Unknown or disabled tool"));
            }
            match call(name, &arguments, discovery, sharing) {
                Ok(value) => {
                    json!({"content":[{"type":"text","text":serde_json::to_string(&value).unwrap()}],"isError":false})
                }
                Err(e) => {
                    json!({"content":[{"type":"text","text":format!("{e:#}")}],"isError":true})
                }
            }
        }
        _ => return Some(error(id, -32601, "Method not found")),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}
fn call(
    name: &str,
    arguments: &Value,
    discovery: &mut Discovery,
    sharing: &mut Sharing,
) -> Result<Value> {
    let args = arguments
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("Arguments must be an object"))?;
    let allowed: &[&str] = match name {
        "inspect_service" | "analyze_application" | "stop_sharing" | "revoke_redirect" => &["id"],
        "create_redirect" => &["slug", "destination", "key"],
        "update_redirect" => &["id", "destination"],
        "extend_redirect" => &["id", "key"],
        "start_sharing" => &["id", "provider", "routes", "approved_services"],
        _ => &[],
    };
    anyhow::ensure!(
        args.keys().all(|k| allowed.contains(&k.as_str())),
        "Unknown argument"
    );
    let id = || {
        arguments["id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("id must be a string"))
    };
    match name {
        "codewhere_profile" => Ok(serde_json::to_value(
            crate::codewhere::Client::configured(false)?.profile()?,
        )?),
        "list_redirects" => Ok(serde_json::to_value(
            crate::codewhere::Client::configured(false)?.shares()?,
        )?),
        "create_redirect" | "update_redirect" | "extend_redirect" | "revoke_redirect" => {
            let string = |key: &str| {
                arguments[key]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("{key} must be a string"))
            };
            let client = crate::codewhere::Client::configured(false)?;
            let share = match name {
                "create_redirect" => {
                    client.create(string("slug")?, string("destination")?, string("key")?)?
                }
                "update_redirect" => client.update(id()?, string("destination")?)?,
                "extend_redirect" => client.extend(id()?, string("key")?)?,
                _ => client.revoke(id()?)?,
            };
            Ok(serde_json::to_value(share)?)
        }
        "discover_ports" => Ok(serde_json::to_value(discovery.scan()?)?),
        "analyze_application" => {
            let services = discovery.scan()?;
            let service = services
                .iter()
                .find(|s| Some(s.id.as_str()) == arguments["id"].as_str())
                .ok_or_else(|| anyhow::anyhow!("Listener not found"))?;
            Ok(serde_json::to_value(crate::application::analyze(
                service, &services,
            ))?)
        }
        "inspect_service" => Ok(serde_json::to_value(crate::select_service(
            discovery,
            id()?,
        )?)?),
        "sharing_status" => Ok(serde_json::to_value(sharing.statuses())?),
        "providers" => Ok(
            json!({"detected":crate::sharing::provider_info(),"configured":Config::load()?.providers}),
        ),
        "start_sharing" => {
            let provider = match args.get("provider") {
                Some(v) => v
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("provider must be a string"))?,
                None => "express",
            };
            let services = discovery.scan()?;
            let service = services
                .iter()
                .find(|s| Some(s.id.as_str()) == arguments["id"].as_str())
                .ok_or_else(|| anyhow::anyhow!("Listener not found"))?;
            let routes =
                serde_json::from_value(arguments.get("routes").cloned().unwrap_or(json!([])))?;
            let app = crate::application::ApprovedApplication::new(service, &services, routes)?;
            let approved: Vec<String> = serde_json::from_value(
                arguments
                    .get("approved_services")
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("Explicit approved_services is required"))?,
            )?;
            let approved: std::collections::BTreeSet<_> = approved.into_iter().collect();
            anyhow::ensure!(
                approved == app.services.keys().cloned().collect(),
                "approved_services must exactly match the primary listener and every explicitly routed service"
            );
            Ok(serde_json::to_value(sharing.start_application(
                app,
                provider,
                &Config::load()?,
            )?)?)
        }
        "stop_sharing" => {
            sharing.stop(id()?)?;
            Ok(json!({"stopped":true}))
        }
        _ => anyhow::bail!("Unknown tool"),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn negotiation_and_sharing_permissions() {
        let mut d = Discovery::new().unwrap();
        let mut s = Sharing::default();
        let mut init = false;
        assert_eq!(
            dispatch(
                &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
                false,
                &mut init,
                &mut d,
                &mut s
            )
            .unwrap()["error"]["code"],
            -32000
        );
        let reply=dispatch(&json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),false,&mut init,&mut d,&mut s).unwrap();
        assert_eq!(reply["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(tools(false).len(), 7);
        assert_eq!(tools(true).len(), 13);
        assert!(
            dispatch(
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                false,
                &mut init,
                &mut d,
                &mut s
            )
            .is_none()
        );
        assert_eq!(dispatch(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"start_sharing"}}),false,&mut init,&mut d,&mut s).unwrap()["error"]["code"],-32602);
    }
}
