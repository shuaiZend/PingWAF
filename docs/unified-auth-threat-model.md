# Unified Authentication Portal — Threat Model

This document covers the unified authentication portal (`/api/v1/unified-auth`
settings plus the loopback listener on `PINGWAF_UNIFIED_AUTH_ADDR`, default
`127.0.0.1:9081`). It records the trust boundaries, concrete threats and
implemented mitigations, the residual risks operators must accept or control,
and the tests that exercise them.

## 1. Scope and assumptions

In scope:

- Portal login (local visitor password and/or one external OIDC provider).
- Portal acting as an OIDC Provider for application sites that enable the
  **Use unified authentication portal** switch in their OIDC configuration
  (internally mapped to the managed built-in provider, which is not selectable
  from the provider picker).
- Per-site client credentials, sessions, authorization codes, external OIDC
  state, CSRF cookies, cookies and rate limits.
- Configuration storage, config versions and encrypted backups.

Out of scope / assumed secure:

- The control-plane PostgreSQL database and admin JWT signing secret.
- The operating system/account isolation of the control-plane host.
- The security of the configured external OIDC provider itself.
- The application site's own origin and its `oidc` plugin session cookies
  (the portal only issues its OIDC session on the portal origin).

Trust assumptions:

- The portal listener is bound to loopback and is only reachable through a
  trusted local reverse proxy (Nginx or a PingWAF data-plane site). That proxy
  **must overwrite** `X-Real-IP` (and normalize/append `X-Forwarded-For` on a
  trusted chain) instead of forwarding client-supplied values. See the Nginx
  example in `docs/user-guide.md`.
- HTTPS is terminated by the proxy or PingWAF; public portal origins and
  non-loopback application callbacks are HTTPS-only. Plain HTTP is accepted
  only for loopback development.
- Administrators use the dashboard API with a valid admin Bearer token; the
  portal management API is administrator-only.

## 2. Assets

| Asset | Where it lives |
| --- | --- |
| Portal master secret (derives per-site client secrets) | `instance_settings["unified_auth"].client_secret` |
| ES256 signing private key | `instance_settings["unified_auth"].private_key_der_b64` |
| Per-site OIDC client secrets | derived on demand in `grpc/config.rs`; never stored in `oidc_providers` |
| Visitor password hashes / disabled / token version | `site_visitors` |
| Portal sessions, external OIDC states, authorization codes | `visitor_auth_states` (codes stored as SHA-256 hashes) |
| External IdP client secret | `oidc_providers.client_secret` |
| Portal cookies | `__Host-pingwaf_sso_session`, `__Host-pingwaf_sso_csrf`, `__Host-pingwaf_sso_oidc_state_<tag>` on HTTPS |

## 3. Threats and mitigations

### 3.1 Browser/login attacks

| Threat | Mitigation |
| --- | --- |
| Login CSRF (attacker logs victim into attacker's account) | `POST /login` requires an exact `Origin` matching the configured portal origin **and** a double-submit CSRF token (`csrf_token` form field == `__Host-pingwaf_sso_csrf` cookie). `/logout` is POST with the same checks. |
| Open redirect via `next` | `safe_next` rejects non-ASCII/control characters, backslashes, `%5c`, protocol-relative `//`, non-relative URLs, and portal auth paths (`/login*`, `/logout`), then verifies the parsed URL stays on the portal origin. |
| Account enumeration / timing | Unknown accounts still run a dummy bcrypt verification; disabled accounts run the real hash verification and return the same `401` body as a wrong password. |
| XSS via portal pages | All reflected values (`next`, error, provider name, domain, session name) are HTML-escaped; responses use `no-store` and `X-Frame-Options: DENY`. |
| Cookie tossing / shadowing from a sibling subdomain | HTTPS cookies use the `__Host-` prefix (`Secure`, `Path=/`, no `Domain`); the cookie parser rejects duplicate same-name cookies fail-closed. HTTP loopback development omits the prefix but still fails closed on duplicates. |
| CSRF cookie reuse across tabs | The CSRF cookie is reused when well-formed so multiple login tabs work; it is bound to the portal origin and validated against the form token. |

### 3.2 Session lifecycle

| Threat | Mitigation |
| --- | --- |
| Disabled visitor keeps using an existing portal session | `authorize` re-loads the visitor, rejects `disabled` and checks `token_version`; authorization grants are re-checked. |
| Login method turned off but old sessions survive | `load_session` and `authorize` check `allows_local()`/`allows_oidc()` for the session kind. Mode changes are in the settings transaction and delete sessions of the disabled method (and pending external states); switching back does not revive deleted sessions. |
| External IdP changed/disabled but old session continues | External sessions store `provider_id` + normalized issuer; `authorize` requires the current provider to be enabled and have the same issuer. Changing provider, issuer, or portal origin revokes affected sessions/states. |
| Portal origin changed | Sessions are bound to the issuer row (`site_id`); changing the origin revokes sessions and pending states. |
| Logout CSRF or deleting non-session rows | Logout is POST + Origin + CSRF and deletes only rows with `kind = unified_session` for the presented session ID. |

### 3.3 OIDC protocol and tokens

| Threat | Mitigation |
| --- | --- |
| Authorization code interception/replay | PKCE S256 required; codes are random 256-bit values stored only as SHA-256; client credentials are per-site (`site-{siteId}` + HMAC-SHA256-derived secret). Code exchange revalidates client, exact redirect URI, PKCE, site OIDC state and (for local accounts) visitor/token_version/site grant **before** signing. |
| Concurrent/repeated code exchange | The code is prepared/signed first and then deleted atomically (`rows_affected == 1`); concurrent exchanges yield one winner, and signing failures do not consume the code. |
| Redirect URI substitution / open redirect | Host must match a configured site (including wildcard domains) that uses the built-in provider; redirect URI must exactly equal the configured `redirect_url` or the derived origin/path. Credentials, fragments, non-default port mismatches and non-loopback HTTP are rejected. |
| External OIDC state replay / tampering / expiry | State is stored server-side and bound to a per-transaction `__Host-` cookie + portal issuer; state is single-use and TTL-bounded. The callback clears the state cookie on success and failure. |
| Nonce replay / ID token substitution | The external callback validates the ID token signature against provider JWKS, checks issuer/audience/nonce, requires `iat` (rejects future `iat`), checks `azp` when present and requires it for multiple audiences, and rejects unsupported algorithms. |
| External IdP endpoint downgrade | External issuer and discovery/token/JWKS endpoints must be HTTPS (HTTP only for loopback), without credentials/query/fragment. Referenced providers are re-validated when their configuration is updated. |
| Cross-issuer subject confusion | Local subjects are `local:<visitor_id>`; external subjects include provider id and normalized issuer: `oidc:<provider_id>:<base64url(issuer)>:<upstream_sub>`. Changing an issuer gives a different subject namespace. |
| Cross-site claim leakage | ID tokens only carry `sub` plus claims allowed by the requested scope (`profile`, `email`, `phone`, `address`) and claims explicitly referenced by that site's `claims_to_headers`/`access_rules`. Upstream-only claims are not forwarded. |
| Built-in provider tampering | The built-in provider row is read-only via the API, its display name is reserved, it stores no master secret, and per-site credentials are injected when building agent config. If settings are disabled/unreadable, the site gate stays fail-closed rather than becoming public. |

### 3.4 Availability and abuse controls

| Threat | Mitigation |
| --- | --- |
| Password/token/authorize brute force or CPU exhaustion | Fixed-window rate limits with separate buckets for portal login, OIDC start/callback, authorize (120/min), token exchange (600/min) and console endpoints; table full fails closed (429). |
| Rate-limit bypass by spoofed forwarding headers | Portal derives client IP from proxy headers only when the TCP peer is loopback. `X-Real-IP` is preferred; `X-Forwarded-For` uses only the right-most hop; malformed headers fall back to the loopback peer (one shared bucket). Proxy operators must overwrite headers. |
| Unbounded public portal listener | Listener address must parse to a loopback IP and is started only when enabled; port is released when disabled; startup binding failure is logged without taking down the control plane; form/body limits cap input at 64 KiB. |
| External IdP outage / misconfiguration | Discovery/exchange/JWKS failures fail closed for the login (5xx/4xx), do not create sessions, and clear pending state cookies. Settings validation rejects unreachable/invalid provider selections at save time. |

### 3.5 Data at rest and backups

- `client_secret` and `private_key_der_b64` are never returned by the admin
  API and are never embedded in agent/site configs (only derived per-site
  secrets are sent to the data plane).
- Configuration versions and `/api/v1/config-versions` output redact both
  fields; rolling back a redacted version preserves the live values.
  Encrypted backups include the settings inside the encrypted payload and
  redact them from API/CLI output. Restoring a redacted snapshot into a fresh
  database without live secrets is refused rather than generating a broken
  portal silently.

## 3.6 Console Auth Center integration (opt-in)

When `PINGWAF_CONSOLE_AUTH_CENTER_ENABLED=true`, Console can complete login
through the auth-center OIDC Provider facade on the existing
`/api/v1/auth/oidc/{id}/start|callback|exchange` routes. The server resolves the
id against both the legacy console provider table and auth-center console
bindings; a UUID present in both is rejected rather than treated as legacy, and
the legacy path is unchanged. Unknown external identities are rejected (no
auto-provisioning, no email merge) and upstream claims never change Console
roles; only an administrator-created account explicitly linked to the external
identity can sign in. Link flows record the initiating administrator and their
token version, and the callback revalidates that the administrator still
exists, is enabled, remains an admin and still has the same token version,
along with the target user, binding and identity uniqueness; links, rejected
links and unlinks emit structured audit events without secrets.

Auth Center console login states are Console-owned security state: the PKCE
verifier is encrypted at rest with the existing `PINGWAF_SECRET_KEY` secretbox
and a state-bound AAD (missing key or decryption failure fails closed with no
plaintext fallback; the ciphertext is deleted with the state row on
consumption/expiry), the post-login redirect is kept server-side and returned
by the exchange endpoint instead of trusting a callback URL `next`, state/code
rows are consumed atomically and cleaned up on expiry (identity mappings are
never TTL-cleaned), and the per-flow state cookie is independent of the legacy
Console cookie, rejects duplicate names and is limited to 5 active flows per
browser. In-process token/JWKS calls are restricted to the explicit loopback
`PINGWAF_AUTH_CENTER_ADDR` (no DNS, no user-provided URL, no proxies or
redirects) while ID tokens are validated against the public auth-center issuer.
Console Auth Center login/link states bind the settings, provider and binding
`config_version` values from start time, and the one-time Console code binds the
versions current after token exchange; callbacks and code exchange reject and
consume stale state/code (disable/re-enable bumps versions, so old rows cannot
be revived), and administrator linking rejects an ID token whose issuer differs
from the current Auth Center metadata issuer. OIDC-only Console policy changes
and changes that can invalidate the last valid administrator authentication
path (Auth Center settings/provider/binding, legacy provider, identity
link/unlink, user disable/demotion) share one PostgreSQL
advisory transaction lock and re-check the invariant before commit, keeping the
local break-glass administrator mandatory. Console logout still clears only
local Console tokens and does not end the auth-center or upstream IdP session.

## 4. Residual risks and operational limits

- **Reverse proxy trust is a deployment responsibility.** If the proxy passes
  client-supplied `X-Real-IP`/`X-Forwarded-For` through, the portal rate-limit
  key can be forged (rate-limit evasion, not authentication bypass). Nginx must
  overwrite `X-Real-IP`; WAF sites fronting the portal should use
  `forwarded_headers = replace`/`off` with trusted proxy ranges.
- **Loopback listener and remote agents.** The portal only listens on the
  control-plane host's loopback interface. In a distributed `server` + remote
  `agent` deployment, the portal site must be served by a control-plane-local
  agent or reached through a tunnel/port-forward.
- **External IdP trust.** Compromise of the configured external IdP can
  authenticate any user it can assert; the portal validates protocol
  soundness, not the IdP's own account security.
- **Portal logout is not global single sign-out.** Signing out clears the
  portal session; existing application-site OIDC session cookies remain valid
  until their own TTL/logout (no `end_session_endpoint` is advertised).
- **Authorization-code TTL window.** Codes are short-lived (120s) and
  permissions/grants are revalidated at exchange; changes after signing a
  token are bounded by the site's normal session TTL and are handled by the
  data plane's session policy.

## 5. Verification

- Rust unit tests in `pingwaf-server/src/api/unified_auth.rs`,
  `rate_limit.rs`, `oidc_providers.rs` and `auth/oidc.rs`.
- Database-backed end-to-end/negative test:
  `pingwaf-server/tests/unified_auth_e2e.rs` (`#[ignore]`d by default because
  it needs `PINGWAF_TEST_DB_URL` pointing at a throwaway PostgreSQL database;
  run with `cargo test -p pingwaf-server --test unified_auth_e2e -- --ignored`),
  covering:
  - local login → authorize → code → token → portal ID-token verification via
    JWKS → portal session;
  - wrong PKCE does not consume a code, replay rejection, expired code/state;
  - site OIDC disabled between authorize and token rejects and does not consume;
  - external stub IdP login; state cookie tamper/missing/replay and clearing;
    nonce mismatch rejection and cookie clearing;
  - provider disabled in DB rejects sessions and new starts; active provider
    disable/delete API returns 409; invalid issuer updates return 400;
  - issuer change revokes old sessions and changes subject namespace;
  - local/oidc mode switches revoke existing sessions and do not revive on
    switch-back;
  - portal logout.
- `scripts/check-api-docs.py` covers all portal and admin routes.
