# Validation — 2026-12-06

## 2026-12-10 dedicated development re-verification

A dedicated, unclaimed real Clerk development instance was established in the authorized Agentbox environment (loopback-only, dedicated storage, pinned development JWKS, test-email convention). Re-ran on 2026-12-10:

- `dbus-run-session -- node native-real.cjs`: the actual native `portside` binary approved a headless code through the unchanged Clerk-backed Codewhere verification page, read its profile from a real Linux Secret Service vault, rotated a server-expired access token, signed out, revoked the account-scoped device session and removed the vault item. **PASSED.** No fixture JWT, no API-created user, no plaintext fallback.
- `cargo test --locked`: **30 passed, 1 ignored**; `cargo fmt --all --check`, `cargo clippy --locked --all-targets -- -D warnings`, Linux release build and the Windows GNU cross-build passed.
- `node tests/runtime.cjs`, `python3 tests/smoke.py target/release/portside` and `python3 tests/terminal.py target/release/portside` passed.

Earlier on 2026-12-06 the same instance completed real browser signup and existing-user sign-in through the normal Clerk forms, device approval, exchange, refresh/rotation and revocation. These are development-instance results only: not production CAPTCHA/email policy, not public deployment. Windows/macOS native vault behavior, public commissioning and Direct isolation remain outstanding.

## Account/Redirect client verification

Executed locally on Linux after integrating the implemented native v1 protocol:

- `cargo test --locked`: **30 passed, 0 failed, 1 ignored**. The ignored test requires an explicitly provided isolated server fixture and was separately executed successfully.
- Formatting, `cargo clippy --locked --all-targets -- -D warnings`, Linux debug/release builds and the Windows GNU cross-build passed. Cross-building does not establish native Windows runtime behavior.
- Native client against the actual server router with disposable data and a signed identity fixture: device approval/exchange, profile, refresh rotation, create/list/get/update/extend/revoke, stable slug and idempotent create/extend retries passed.
- Real Unix terminal account workflow: explicit in-memory login, attach/update an existing Express transport without restart or slug rename, manual extension, redirect-only revocation, sign-out and local tunnel stop passed. The transport is a local process fixture; this is not a live Cloudflare test. Fixture redirect serving returned 302 before revocation and 404 after it. No token prefixes appeared in local JSON configuration.
- `node tests/runtime.cjs` passed the supported browser-adapter operations in a Node VM.
- Failure tests cover cancellation, polling backoff, foreign verification-URL rejection, uncertain refresh interruption without replay, redacted schema errors and account-worker navigation.
- `tests/smoke.py` passed, including isolated account configuration preserving existing provider config, unavailable Linux credential-store rejection without plaintext fallback, local-only sign-out and account MCP failures leaving discovery usable.
- `tests/terminal.py` passed discovery/navigation/approval/process confirmation/monochrome/terminal restoration checks.

Not verified in that source-fixture pass: production deployment/DNS/TLS, current public Express reachability, successful persistent credential-vault operation on native Windows/macOS, or Direct gateway isolation. (The later 2026-12-10 development re-verification above adds live Clerk development journeys and the Linux Secret Service vault.) Production account access and Direct remain gated. Server-side adversarial ownership/quota/expiry checks are reported separately by the server implementer; the client fixture does not replace them.

## Earlier independent-sharing verification

The following results precede the account integration. The public tunnel test and official download were **not rerun** in the account pass. A later server-side verification reported failed public Express reachability; the earlier success below is not current live acceptance.

Executed locally on Linux:

- Rust unit/integration tests: **19 passed**, including real local HTTP/WebSocket proxy fixtures and a listener-disappearance guard.
- `cargo fmt --all --check`, `cargo clippy --locked --all-targets -- -D warnings`, Linux builds and Windows GNU cross-build passed.
- `tests/smoke.py`: real local HTTP discovery, process ownership, exact listener inspection, related-service suggestions, non-HTTP exclusion, approval/conflict validation, isolated configuration/MCP installation, concurrent provider edits, optional auth behavior, actual stdio MCP and forced-parent-exit transport cleanup passed.
- `tests/smoke.py --public`: an actual Cloudflare Quick Tunnel exposed a frontend and an explicitly approved backend through the local proxy. HTTPS, asset/nested/API paths, stripped backend path, redirects, cookies, WebSocket upgrade and inaccessibility after stop passed. A first run failed public DNS resolution; a later run succeeded after propagation. Final transport health is also checked by the script.
- Official cloudflared download was verified against its release-provided SHA-256 digest, its executable version was checked, and the managed executable was discovered without PATH. Deliberate modification of that test installation was rejected before execution.
- `node tests/runtime.cjs`: supported fetch/Request, XHR, WebSocket/HMR, history and unapproved localhost rejection passed in a Node VM.
- `tests/terminal.py`: real Unix PTY discovery, search, option navigation, sharing review/cancel, process termination confirmation, NO_COLOR, clean exit and alternate-screen restoration passed. This uses the development-only pyte screen parser.
- Local current-tree/history secret-pattern checks found no high-confidence matches. Private notes/configuration ignore rules and the sanitized .env.example exception were verified. This is not a guarantee that every possible secret pattern is covered.

Not executed or not available:

- Native Windows/macOS runtime, installer and terminal tests; GitHub Actions has not been run or published.
- Real credentials/custom-domain DNS provisioning, domain enumeration, remote managed tunnel tokens or other publishing backends.
- Exhaustive framework/browser testing. Framework evidence and limited adapters are not a universal compatibility guarantee.
- At that earlier stage, Codewhere authentication and Redirect implementation were absent. The account-client verification above supersedes that status; live acceptance and Direct remain outstanding.

No Codewhere production change, new domain, paid service or GitHub publication was performed. Public testing used disposable local fixtures and stopped the owned tunnels afterward.
