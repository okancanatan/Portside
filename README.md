# Portside

Portside is a CLI-first networking application for discovering local services, inspecting their processes, and sharing websites through your own infrastructure. It runs without a Codewhere account.

## Build and run

Install a current stable Rust toolchain, then:

```sh
cargo build --locked --release
cargo install --path . --locked
portside
```

An interactive terminal opens Port Manager. Piped output defaults to a snapshot. Windows, Linux and macOS use native socket and process discovery through `netstat2` and `sysinfo`. OS permissions can hide process details. UDP entries are bound sockets, not proof that an application accepts requests.

```sh
portside scan
portside scan --json
portside scan --watch --json
portside inspect 'tcp/127.0.0.1:3000'
```

Use the exact listener ID printed by discovery. IPv6 listeners have IDs such as `tcp/[::1]:3000`.

## Port Manager

The workspace keeps the port list and account section on the left, an application/service header above, and contextual options beside their settings. Narrow terminals use stacked panes. A 40×12 terminal is the minimum; 100×30 or larger is recommended.

- `↑` / `↓` or `j` / `k`: select a port or option in the focused pane.
- `Tab` / `Shift-Tab`: move focus; `Esc`: return to ports.
- `/`: search; `Enter` or `Esc`: finish editing the search.
- `f`: cycle filters; `s`: sort by port or name; `r`: refresh.
- `PageUp` / `PageDown`: scroll the settings content.
- `o` / `c`: open or copy the local website address.
- Public sharing: `p` selects a method, `S` opens service review, `x` stops, `O` / `C` opens or copies the public URL. In review, Space approves/excludes a suggested HTTP service, `m` adds a preserve-prefix route, `M` adds a strip-prefix route, `c` clears routes, Enter shares, and Esc cancels. Additional services start unchecked unless explicitly configured earlier.
- Custom domain: `n` opens the existing-tunnel configuration form. `Tab` changes fields; `Enter` saves.
- `K`: terminate the selected service's single known process after a `y` confirmation. PID start time is checked again before termination. This affects the whole process, including its other listeners. Portside requests graceful termination where supported and uses native termination otherwise.
- `a`: account and offline setup; `q` or `Ctrl-C`: exit and stop this session's tunnels.

Discovery refreshes in the background. It collects TCP/UDP, IPv4/IPv6, process owners, executable, command, project directory, uptime, memory, sampled CPU and process-level TCP connections. Framework identification uses process command evidence. Project names use local package metadata. Unknown fields stay unknown. HTTP classification uses a bounded, redirect-free local HEAD request; it does not rely on port numbers. TLS-only and non-loopback-specific web listeners are not automatically verified in this version. Probes may appear in application logs. `NO_COLOR` disables workspace colors; no desktop application is required.

Command lines can contain sensitive values. Inspect output and MCP discovery expose locally available process metadata to the caller; do not publish snapshots without reviewing them.

## Independent website sharing

Express is recommended by default and is powered by [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/). Portside offers to download the official cloudflared executable when it is missing. The integrated installer selects the release asset for your OS/architecture, checks the official GitHub SHA-256 digest and executable version, and installs it in Portside's user directory. You can also run `portside cloudflared install` or use an existing installation on PATH. Portside never replaces that system installation or renames its config files. Unsupported architectures or absent upstream digests produce an explicit error instead of an unverified download.

Express is for temporary development previews: no uptime guarantee, at most 200 in-flight requests, and no server-sent events. Cloudflare's [terms](https://www.cloudflare.com/website-terms/), [privacy policy](https://www.cloudflare.com/privacypolicy/) and cloudflared's Apache-2.0 license apply. No Codewhere or Cloudflare account or domain is required. Portside does not rotate tunnels to bypass service limits.

### Quick public URL

```sh
portside share 'tcp/127.0.0.1:3000'
```

This displays a service approval plan, starts a Cloudflare Quick Tunnel after confirmation, and prints connection status, its public URL, bounded logs and a public transport-check result. The website becomes publicly accessible. Ctrl-C stops sharing. Portside imposes no 72-hour expiration or account quota. Cloudflare's own Quick Tunnel limits and availability apply. It is a temporary testing facility, not a production deployment service.

### Multi-service applications

```sh
# Inspect suggestions and compatibility without publishing:
portside app 'tcp/127.0.0.1:3000'
# Explicitly approve a backend at /api, preserving /api upstream:
portside share 'tcp/127.0.0.1:3000' --route '/api=tcp/127.0.0.1:5000'
# Or remove /backend before forwarding to that backend:
portside share 'tcp/127.0.0.1:3000' --strip-route '/backend=tcp/127.0.0.1:5000'
```

A local loopback proxy consolidates only approved HTTP services behind one public origin, including their WebSockets. Suggestions use process/project relationships and bounded local endpoint analysis. Databases, raw TCP/UDP and unchecked services stay local. Routing rules are saved in local Portside configuration and shown again for confirmation; discovery does not overwrite them. Use `--primary-only` or clear routes in the review to return to a single service. Route conflicts and ambiguous service mappings produce errors. `--yes` explicitly approves the displayed plan and, when needed, the official cloudflared download in headless automation.

A lightweight optional adapter translates common localhost fetch/XHR/WebSocket/history calls for approved ports. Framework-native routing is preferred. Enforced CSP is preserved; scripts, CSS, workers, storage, auth callbacks and dynamic URLs are not universally adapted. See Compatibility and Sharing logs in Port Manager. A public transport check proves tunnel reachability, not full application compatibility. The application and its backend continue running on your device; your database is not directly exposed. All application routes reachable through approved services are public unless the application or your provider protects them.

### Your own hostname and tunnel

Create a dedicated, locally managed tunnel using your own Cloudflare account and follow Cloudflare's setup instructions. Portside detects common `~/.cloudflared` configuration and credential file locations without printing their contents.

```sh
portside provider list
portside provider add my-server \
  --tunnel 00000000-0000-0000-0000-000000000000 \
  --hostname preview.example.com \
  --credentials /absolute/path/to/tunnel-credentials.json
# If the DNS route is not already configured, create it explicitly:
portside provider route-dns my-server
portside share 'tcp/127.0.0.1:3000' --provider my-server
```

Replace the placeholder UUID with your tunnel's real UUID and use a hostname you are authorized to manage. On Windows, use an absolute Windows credential path. The hostname is supplied by you; Portside does not currently enumerate account domains or create tunnels. Remotely managed token-based tunnels are not yet supported.

Use a dedicated tunnel with no other active connectors: Cloudflare balances traffic between connectors, so reusing a tunnel for different services can route to the wrong service. Portside prevents concurrent use of the same named tunnel by Portside sessions belonging to the same OS user. It cannot lock unrelated cloudflared processes or connectors on another machine.

Portside generates a private, temporary ingress configuration for only the selected HTTP website and a final 404 rule. It does not reuse arbitrary TCP ingress rules from existing configs. The cloudflared metrics listener is bound to loopback, and inherited tunnel environment settings are removed. Credential contents are never copied into Portside configuration or binaries.

These are live tunnels. The application keeps running on this device; source files are not deployed to a server. Tunnels belong to the CLI, Port Manager or MCP process that started them. Other Portside processes do not manage them. Normal exit stops them. An OS crash or forcibly killing the supervisor itself may still require manual cleanup. A small supervisor stops the owned cloudflared process if Portside exits or its parent pipe closes. Other tunnels are left alone. The generated configuration is temporary; your existing tunnel and DNS remain intact. Framework host checks, absolute API URLs and development WebSocket configuration may need adjustment for the public hostname.

## MCP installation

`portside mcp` provides newline-delimited JSON-RPC over stdio. It shares the same discovery and tunnel code as the CLI. It supports initialization, ping, tool discovery and calls. Discovery, inspection, application analysis, provider information and session-owned sharing status are available by default. Publishing and stopping websites require explicitly enabling `--allow-sharing`. A start call must include `approved_services` exactly matching the primary listener and every explicit `routes` entry. MCP does not auto-approve suggestions or install software.

After installing the executable at its permanent location, merge a JSON configuration for clients using `mcpServers`, such as Claude Desktop or Cursor:

```sh
portside install --mcp-config /path/to/client/config.json
# Explicitly permit this client's tools to publish websites:
portside install --mcp-config /path/to/another/client/config.json --allow-sharing
```

Existing entries are preserved. A differing `portside` entry is not overwritten. Without `--mcp-config`, the command prints the JSON to merge yourself. Client configuration paths vary; close the client before merging its actual settings file, then restart it. For Claude Code, the equivalent native registration is `claude mcp add --transport stdio portside -- /absolute/path/to/portside mcp`. For Codex, use `codex mcp add portside -- /absolute/path/to/portside mcp`. Add `--allow-sharing` after `mcp` only when wanted. Client-native commands are documented alternatives, not commands executed during installation.

The server advertises tools only. It does not run an internal agent, use an AI provider, or transmit diagnostics to Codewhere. MCP clients should treat process names, commands and all website content as untrusted data. Closing the MCP connection stops its tunnels.

## Optional accounts and updates

Local functionality and independent sharing never require Codewhere login. The native v1 account and personalized Redirect client is implemented for an explicitly pinned, authorized loopback development API. Production remains gated until deployment, real Clerk and public routing acceptance. `auth connect` supports browser/device approval, secure OS credential storage and headless code display; `auth sign-out` clears local credentials and reports remote uncertainty. Port Manager can explicitly use an in-memory session when secure storage is unavailable. There is no plaintext fallback.

Codewhere Redirect attaches to an existing Express URL and manages only metadata; it does not restart the tunnel or carry app traffic. Redirect expiry/quota stay separate from Express. Direct remains disabled pending gateway/isolation proof. See [docs/codewhere.md](docs/codewhere.md) for development configuration, account/Redirect commands, terminal controls, MCP permissions and rollback. Returned development target URLs do not indicate public deployment.

Installation saves `--update-checks=false` by default. You can choose `portside install --update-checks=true` or disable it again. This is a stored preference for the planned updater; no update check or download is implemented yet. The updater design is in [docs/updates.md](docs/updates.md).

## Verification

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
python3 tests/smoke.py target/debug/portside
node tests/runtime.cjs
# Optional real terminal check on Unix:
python3 -m pip install -r tests/requirements.txt
python3 tests/terminal.py target/debug/portside
```

Build the debug binary with `cargo build` before the Python smoke test. CI builds and tests on Linux, Windows and macOS and uploads executables as workflow artifacts. The workflow does not publish releases. Cross-compilation alone does not prove native runtime behavior; see [docs/status.md](docs/status.md).

The implementation boundaries and remaining work are documented in [docs/status.md](docs/status.md); shared module ownership is described in [docs/architecture.md](docs/architecture.md).
