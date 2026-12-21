# Optional Codewhere client — development verification

The native v1 account and Redirect client is implemented. Production access remains disabled in the client until an owner-approved server deployment, real Clerk journeys and public routing acceptance are complete. Direct remains disabled independently. Express and custom domains require no Codewhere account and do not depend on this client.

## Development configuration

An authorized developer can pin an authorized loopback development API, for example:

```sh
# Replace 8080 with the actual authorized development API port.
portside auth configure-development http://127.0.0.1:8080
portside auth connect --no-browser --label 'My development device'
portside auth status
portside auth sign-out
```

Only an explicit loopback IP HTTP origin is accepted for development. No arbitrary remote API override, client secret, token argument or Origin/cookie authentication is supported. Production will use the pinned account origin after commissioning. A development record's returned production-target URL does not prove public DNS, TLS or serving availability.

Connection prints a six-character code and the validated verification URL. The browser page reuses Codewhere sign-in/sign-up and asks for approval. `--no-browser` works with a printed URL/code; a remote development loopback API still requires authorized access to that development environment. Ctrl-C cancels the pending grant. Server polling intervals and slowdown responses are honored; a lost one-use exchange requires a new approval.

Persistent sessions use Windows Credential Manager, macOS Keychain, or Linux Secret Service through keyring. Linux needs an available/unlocked Secret Service session. There is no plaintext fallback. Token pairs are stored together, bound to account origin/account/session identity. Refreshes are serialized across processes. A marker is saved before rotation: interrupted or uncertain rotation requires reconnecting, never replaying an old refresh token.

Port Manager's account pane (`a`) supports Enter to connect/check the secure session and `e` to explicitly choose an in-memory session for that Port Manager process. No automatic fallback occurs. Keep that process open and sign out before closing if you want the server device session revoked. Ephemeral credentials are unavailable to a different CLI/MCP process.

Sign-out removes local credentials and attempts remote revocation. If the server is unreachable, remote revocation is reported as unconfirmed. `portside auth sign-out --local-only` clears local credentials without contacting an account server, including during rollback; revoke the device through Codewhere when possible. A locked/unavailable OS store can prevent credential deletion; that failure is reported, not represented as successful cleanup. Signing out does not revoke Redirect records or stop Express.

## Redirect management

For an existing Express URL:

```sh
portside redirect create my-demo --destination https://example-preview.trycloudflare.com
portside redirect list
portside redirect get SHARE_ID
portside redirect update SHARE_ID --destination https://another-preview.trycloudflare.com
portside redirect extend SHARE_ID
portside redirect revoke SHARE_ID
```

Replace the examples with actual owned shares and a running Express URL. The v1 destination is a canonical HTTPS Quick Tunnel origin only. Independent destinations/custom domains stay in the independent publishing workflow. Create/extend commands print their idempotency key; preserve it and pass `--key SAME_KEY` on an uncertain retry. Do not issue a new extension key merely to retry a lost response. Destination updates preserve slug and expiry; extension is a separate explicit action.

In Port Manager, connect/check an account, then select Codewhere Redirect under Public sharing. It uses an existing Express tunnel when available or reviews/starts an Express tunnel before asking for a slug. `d` attaches a redirect to an existing Express share. Reusing that session's existing redirect updates its destination without renaming its slug. No transport restart is required. The account pane offers share selection, `v` to revoke only the selected link, `E` for an explicit 72-hour extension, `u` to update its destination to the selected Express URL, and `t` to retry the same pending operation/key. `c` discards only local retry state; inspect server records after uncertain outcomes.

Copying/opening the selected Codewhere method uses its short target URL. The visitor's browser changes to the Cloudflare address after redirection. Development-only target URLs are labeled as uncommissioned.

The server owns the combined ten-active-slug quota, 72-hour expiry, manual extension, account authorization, reserved names and permanent slug tombstones. Native clients cannot override those rules. Expiry/revocation of a redirect does not terminate the separate Express URL. Stopping the local transport does not automatically remove a redirect record; revoke that link separately if wanted. Express and independent custom domains have no Codewhere-imposed expiry or quota.

## MCP

Read-only account tools are `codewhere_profile` and `list_redirects`. `--allow-sharing` also enables `create_redirect`, `update_redirect`, `extend_redirect` and `revoke_redirect`, in addition to local tunnel operations. Create/extend require an explicit stable request key. Authentication is completed separately through the CLI/terminal; no tokens belong in MCP config or tool arguments. A Redirect operation does not launch/stop local services. Account failures return tool errors while independent discovery/sharing remain usable.

## State and rollback

Existing `config.json` and provider/route data are unchanged. Account-origin selection and a non-secret secure-store locator are kept in separate `codewhere-state.json`; credentials exist only in the OS vault or explicit in-memory session. Atomic replacement and a separate account lock protect state and rotation. Older Portside builds ignore this additional file and retain their independent workflows.

No destructive migration exists. Roll back to an older executable without rewriting the existing provider config. Sign out first when possible; local-only sign-out is available if remote APIs are disabled. Do not delete unrelated OS credentials, account data or server share records. Server deployment and rollback belong to the owner-approved Codewhere implementation process.

## Verification limits

The client is tested against scripted failure responses, the actual Codewhere router with a signed Clerk fixture and isolated test data, and a dedicated real Clerk development instance (`+clerk_test` signup, pinned development JWKS) that completed live browser sign-up/sign-in, device approval, refresh rotation and revocation plus the real Linux Secret Service vault lifecycle. The terminal integration also uses a local transport process fixture. These checks are not a public production deployment, public Cloudflare reachability, or proof of persistent-vault success on Windows or macOS. Native Windows/macOS vault and runtime acceptance and production commissioning remain outstanding.
