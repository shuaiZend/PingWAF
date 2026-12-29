---
title: Security
description: How to report a vulnerability privately, which versions receive security fixes, and the hardening steps to take before exposing PingWAF to the internet.
minutes: 8
---

## Reporting a vulnerability

PingWAF sits in the request path of the applications it protects, so a
vulnerability in it matters as much as one in the sites behind it. Please
report privately — never in a public issue, discussion or pull request.

- **GitHub private vulnerability reporting (preferred):**
  [Report a vulnerability](https://github.com/shuaiZend/PingWAF/security/advisories/new)
  — private, tracked, and the fastest route to a fix.
- **Email:** `security@pingwaf.com`, monitored by at least two maintainers. A
  PGP key is being published; until its fingerprint is listed here, send a
  plain-text summary first and we will reply with a key.

Include the affected version, run mode (`all-in-one`, `server`, `agent`), TLS
backend, reproduction steps and attack prerequisites, and redact tokens and
passwords. We acknowledge within three business days, keep you updated weekly
while a fix is developed, and coordinate disclosure after the fix ships (or at
90 days, whichever comes first). The full policy is in
[SECURITY.md](https://github.com/shuaiZend/PingWAF/blob/main/SECURITY.md).

## Supported versions

| Version | Status | Security fixes |
| --- | --- | --- |
| `0.32.x` (current line) | Supported | Yes |
| `0.31.x` | Critical fixes only | On request, best effort |
| `0.30.x` and older | End of life | No |

Only the current release line is guaranteed to receive security patches;
security fixes ship in patch releases and are listed under `### Security` in
the [changelog](https://github.com/shuaiZend/PingWAF/blob/main/CHANGELOG.md).

## Tunnels and the trust boundary

A tunnel connector never hands its credential to an edge: the control plane mints a short-lived Ed25519 **session token** (key derived from `jwt_secret`, one hour by default) and the edge verifies the signature, the tunnel id and the expiry against the public key in its rule bundle. A captured token expires and cannot be replayed against another tunnel. The connector pins the edge's certificate.

One tunnel is one trust domain: every edge that serves a site bound to it can ask the connector for any of that tunnel's targets, so split network segments across separate tunnels. Revocation converges while the edge can reach the control plane — the next rule bundle drops the tunnel's key; a partitioned edge keeps the last policy it received, exactly like the deployment's fail-open rule cache. Deleting a tunnel that origin pools still reference is refused (`409`) unless `?force=true`, because the pools would otherwise start dialing the internal addresses directly.

## Hardening before exposure

The console ships with development-friendly defaults. Before exposing an
instance to a network you do not control:

1. **Credentials** — change the seeded administrator password, set
   `PINGWAF_JWT_SECRET` and `PINGWAF_SECRET_KEY` to 32 random bytes each, close
   self-service registration (`PINGWAF_ALLOW_REGISTRATION=false`), and move the
   PostgreSQL password away from the default.
2. **Network** — bind the console (`9080`) to loopback or a private interface
   and reach it through a VPN or reverse proxy; expose the gRPC port (`9090`)
   only to agent hosts; never expose PostgreSQL (`5432`).
3. **TLS** — upload a real certificate for the console or terminate TLS in
   front of it; enable HTTPS and HSTS on every site; keep gRPC TLS on.
4. **Secrets at rest** — `PINGWAF_SECRET_KEY` seals notification-channel
   secrets, the AI provider key and backup-target credentials. Without it those
   fields are stored in clear text. Back the key up separately; there is no
   online rotation yet.
5. **Logs** — access logs keep request/response headers verbatim (including
   `Authorization`, `Cookie` and `Set-Cookie`) and up to 8 KiB of each body, for
   180 days by default. Treat PostgreSQL and Elasticsearch as credential
   stores and shorten retention where possible.
6. **MCP and AI** — a `write` MCP key is a fleet-wide administrator
   credential; a `read` key only sees its owner's sites. The built-in AI
   assistant sends tool results (sites, logs, WAF events, audit entries) to the
   provider you configure, so enable it only where that data may leave the
   deployment.

The complete checklist — with the exact environment variables, backup steps and
rotation caveats — is in
[SECURITY.md](https://github.com/shuaiZend/PingWAF/blob/main/SECURITY.md#hardening-checklist)
and [docs/deployment.md](https://github.com/shuaiZend/PingWAF/blob/main/docs/deployment.md).

## Unified authentication portal

When several sites share one external OIDC provider, the optional unified
authentication portal gives them one login page and one callback URL to
register with the provider. Configure it under **Security Assets → Site auth →
Unified authentication**: set the public portal origin (HTTPS outside
localhost), choose Password, OIDC, or both, and point a normal PingWAF site's
upstream at the loopback portal listener (`127.0.0.1:9081` by default;
`PINGWAF_UNIFIED_AUTH_ADDR` overrides it). Application sites then turn on
**Use unified authentication portal** in their OIDC configuration; the managed
provider is selected internally and the panel shows the actual authentication
source. The external IdP only needs `<portal-origin>/login/oidc/callback`.

The listener binds loopback only. Its rate limiter trusts `X-Real-IP`, then
the right-most `X-Forwarded-For` hop, only from a loopback peer — the fronting
proxy must overwrite those headers and never pass client-supplied values
through; a PingWAF site in front should use `forwarded_headers = replace` or
`off`. Sessions are revoked when the login mode, provider, issuer or portal
origin changes. Configuration versions and backups redact the portal master
secret and ES256 private key; restoring a redacted snapshot without the live
secret is refused. See the
[unified authentication threat model](https://github.com/shuaiZend/PingWAF/blob/main/docs/unified-auth-threat-model.md)
for the trust boundaries and residual risks.

A site's OIDC gate keeps its own cookie secret. The console can generate a
64-character lowercase hex secret (32 random bytes, 256 bits of entropy);
manual values must be 16–256 characters and at most 256 UTF-8 bytes, with no
character-set restriction (base64 `+ / =`, spaces/punctuation and non-ASCII
are accepted). After saving it is masked, so there is no need to keep the
plaintext locally.
