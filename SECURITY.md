# Security Policy

## Supported Versions

Only the latest release line receives security fixes:

| Version | Supported |
| ------- | --------- |
| `3.2.x` | Yes       |
| `< 3.2` | No        |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues or pull requests.

Instead, report suspected vulnerabilities privately using **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab).

Include as much of the following as practical:

- Affected component (for example: OAuth flow, Admin UI, MCP tool guard, `gw_core`, Native Messaging host, or release packaging).
- Expected and observed behavior, with sensitive details removed. Do not attach credentials, cookies or live tokens.
- Potential impact and suggested mitigation, if known.

### Response Expectations

- Acknowledgement within 72 hours.
- Triage and severity assessment within 7 days.
- Coordinated disclosure after a fix or mitigation is published.

## Security Model & Boundaries

Gemini Gateway is designed as a **local-first MCP bridge** with explicit opt-in boundaries:

- Both listeners default to loopback. Binding the MCP listener to a non-loopback address requires explicit `GATEWAY_ALLOW_NON_LOOPBACK=1`; this does not change the admin listener. Neither Tailscale Funnel nor Cloudflare Tunnel needs a non-loopback bind: forward only to `http://127.0.0.1:8787`. Never expose port 8788. The installer requires explicit consent before creating a persistent Tailscale Funnel to port 8787. A Tailscale login alone grants no consent. Skipping setup leaves existing mappings in place. The admin console stays on 127.0.0.1:8788 with its own session, and admin loopback checks accept all standard loopback representations (`127.0.0.1`, `::1`, and `localhost`) while failing closed if client address metadata is missing.
- **Authentication & throttling**: OAuth 2.1 with PKCE, login throttling, explicit `allowed_public_origins`, `allowed_redirect_hosts`, and channel-scoped client grants. The public edition does not require an extension. If you explicitly set `GATEWAY_LOGIN_PASSWORD`, it must contain at least 12 characters after trimming leading and trailing whitespace. Without an override, use the locally generated gateway password.
- **Project & write isolation**: File access is restricted to explicitly registered projects and guarded against symlink/junction traversal (`path_guard.py`, `gw_core`).
- **Execution and Dot authorization are application controls, not OS isolation.** `exec_armed` is a soft gate on general commands; `enable_dispatch` separately controls local agent dispatch. An allowed process runs with its host account’s OS permissions. Use a separate low-privilege account or OS sandbox if you need host isolation. A Dot grant authorizes a specific connection/project handoff; an event or a task description cannot grant filesystem or execution rights.
- **Secret redaction**: Output redaction (`redact.py`, `gw_core`) can mask known credential formats before returning logs, snapshots, or workflow guides.
- **Workflow guides are data, not privileges**: Built-in and user workflow guides (`workflow_guides.py`) never grant additional tools, permissions, or approval bypasses.
- **Opening workflow guides locally (`POST /admin/api/workflows/open`)**: This admin-console action validates that `source` is `builtin` or `user` and that `file` is a single regular `.md` filename inside the corresponding workflows directory (rejecting traversal, symlinks, junctions, and out-of-boundary paths). Opening a `builtin` guide first copies it into the user workflows directory if no override exists yet, leaving the built-in file untouched, then launches the resolved `.md` file with the OS default handler (`os.startfile` on Windows, `open` on macOS, `xdg-open` on Linux). The risk is equivalent to the local user double-clicking that `.md` file. The route is guarded by the `cockpit_api` policy (`127.0.0.1` loopback, authenticated `gw_admin_session` cookie, loopback `Host`, required allowlisted `Origin`, `X-Gateway-CSRF: 1`, and `allow_extension=False`).

## Verifying Release Artifacts

Official Windows x64 releases include:

1. `SHA256SUMS.txt` — verify the downloaded archive and wheel SHA-256 checksums.
2. `release-manifest.json` — locks the release version, `gw_core` wheel filename (`cp312-cp312-win_amd64`), `release` profile, protocol version `1`, `src_hash`, and wheel SHA-256.
3. **GitHub Artifact Attestations** — verify build provenance using the GitHub CLI:

```powershell
gh attestation verify gemini-gateway-v<VERSION>-win-x64.zip --repo <GITHUB_OWNER>/gemini-gateway
```

Replace `<VERSION>` and `<GITHUB_OWNER>` with the release version and the verified owner of the repository you downloaded it from. The placeholders do not identify a publisher.
