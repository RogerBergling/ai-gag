# Deployment

## Compose topology

`compose.yaml` runs two services:

| Service | Image | Exposure | Volumes | UID |
| --- | --- | --- | --- | --- |
| `ai-gag` | `ghcr.io/rogerbergling/ai-gag:latest` | `${AI_GAG_BIND:-127.0.0.1}:${AI_GAG_PORT:-8080}:8080` | `ai-gag-data:/data`, `sanitized-workspace:/workspace` | `1000:1000` |
| `opencode` | `ghcr.io/rogerbergling/ai-gag-opencode:latest` | none (internal only) | `opencode-data:/data`, `sanitized-workspace:/workspace` | `1000:1000` |

Both containers:

- `read_only: true` root filesystem
- `/tmp` tmpfs with `noexec,nosuid,nodev`
- `cap_drop: ALL`
- `security_opt: no-new-privileges:true`
- `pids_limit` and `mem_limit`
- healthchecks and log rotation

The app binds to loopback by default. Put a TLS-terminating reverse proxy with authentication (SSO, OIDC, mTLS, VPN) in front for any shared use. There is no app login by design (internal-only), while demo mode is safe to expose because it never sends uploaded content or calls any model/external endpoint.

## Reverse proxy notes

- Forward to `http://127.0.0.1:8080`.
- Set `APP_PUBLIC_ORIGIN=https://ai-gag.example.internal` if the proxy rewrites `Host`; the API checks same-origin `Origin`/`Sec-Fetch-Site` on POST/DELETE.
- Set `APP_TRUST_PROXY=true` only behind a trusted proxy that sets `X-Real-IP` (used for rate-limit keys), or leave false to key on the socket address.
- Allow request bodies slightly above 4× `maxUploadBytes`/attachment cap for AI sends; timeouts should exceed `AI_TIMEOUT_MS` (default 120s, max 300s) for SSE responses. Preserve streaming (disable proxy buffering for `/api/ai/stream`).
- Response security headers are emitted by the app; avoid proxies that strip CSP/HSTS or cache `/api/*` (the app sends `Cache-Control: no-store`).
- Keep port 4096 of the OpenCode container unpublished. If you need to debug it, use an SSH tunnel or `docker exec`, never a public port.

## GHCR publishing

`.github/workflows/publish.yml` runs on pushes to `main`, `v*.*.*` tags and manual dispatch:

1. Verifies `npm ci`, production dependency audit and `npm run check` (typecheck, lint, tests, build).
2. Builds and pushes multi-arch (`linux/amd64`, `linux/arm64`) images to:
   - `ghcr.io/rogerbergling/ai-gag`
   - `ghcr.io/rogerbergling/ai-gag-opencode`
3. Tags: `latest` on default branch, branch tags, semver tags for `v*.*.*`, `sha-*`; builds include provenance and SBOM attestations.
4. Runs Trivy against both published digests with `scanners: vuln`, `vuln-type: os,library`, `severity: HIGH,CRITICAL`, `ignore-unfixed: true`, `exit-code: 1`.
5. Signs both images with keyless cosign and writes a job summary.

First publish note: GHCR packages can default to private. Either set the package visibility to public in GitHub package settings or authenticate before pulling:

```bash
echo "$GHCR_TOKEN" | docker login ghcr.io -u <owner> --password-stdin
```

Verify signatures/digests as appropriate for your environment; pin images by digest in production.

## Demo deployment

For a public or internal showcase, run a separate instance:

```dotenv
DEMO_MODE=true
AI_ENABLED=false
OPENCODE_API_KEY=
```

The app serves synthetic fixtures, fictional model catalog/usage, seeded fake history and simulated answers. No uploaded content leaves the browser to the backend in demo mode (artifact content is omitted from demo AI requests; the demo endpoint only receives metadata/question/audit counts). You can run only the app container for a demo if you prefer; the compose stack still starts OpenCode internally without a key, but it is never called.

## Troubleshooting

### `all predefined address pools have been fully subnetted`

Docker has run out of address space in its default network pools (common on hosts with many old Compose projects). The Compose file requests an explicit subnet (`AI_GAG_SUBNET`, default `192.0.2.0/24`) so it no longer depends on the default pools. If that CIDR is already used on your host, either free unused Docker networks or choose a free CIDR:

```bash
docker network ls
# Review first; prune only removes networks not used by any container:
docker network prune
# Or choose a free private CIDR and set it in .env, then restart:
# AI_GAG_SUBNET=192.0.2.0/24
docker compose up -d
```

If Docker reports a subnet overlap, pick another non-overlapping CIDR (for example a free `/24` in `10.x`, `172.x` outside used ranges, or another RFC 5737 range) and update `AI_GAG_SUBNET` in `.env`.

## Data and retention

| Data | Location | Retention |
| --- | --- | --- |
| Original upload | Browser tab/Worker memory only | Until cleared/reloaded; never sent to backend |
| Sanitized artifact | `sanitized-workspace` volume `/workspace/artifacts/<uuid>/` | Deleted by cleanup after `SANITIZED_RETENTION_MINUTES` (default 60); failed sends remove immediately |
| App metadata + audits | `ai-gag-data` volume `/data/ai-gag.sqlite` | Until session deleted or volume removed |
| OpenCode session history/config | `opencode-data` volume `/data` | Until session deleted in History or volume removed |
| `.env` | Host file, mode `0600` | Operator-managed; never baked into images |

Back up `opencode-data` only if you need conversation history. Deleting a session in the UI removes app metadata/audit rows and calls OpenCode `DELETE /api/session/:id`.

## Upgrades and hardening checklist

1. Keep `.env` permissions `0600`, never commit it, rotate `OPENCODE_PASSWORD` and the Go key if exposed.
2. Pin images by digest in production; rebuild/redeploy after Dependabot updates or base-image security fixes.
3. Review `MAX_UPLOAD_MB` (runtime editable, no rebuild), `SANITIZED_RETENTION_MINUTES`, `AI_RATE_LIMIT_PER_MINUTE` and `AI_TIMEOUT_MS`.
4. Keep the OpenCode image tag/digest current; the managed config denies all tools, but keep it mounted at `/etc/opencode/opencode.json`.
5. Confirm the app port remains on loopback/private network unless behind an authenticated TLS proxy.
6. Monitor disk usage of `opencode-data` if conversations are long-lived; prune old sessions from History.
7. Verify CSP remains `connect-src 'self'`, `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'` after proxying.
8. For demo, verify `DEMO_MODE=true`, `AI_ENABLED=false`, empty key, and no external requests in browser network tools.
