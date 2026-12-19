# Gemini Gateway

[简体中文](README.md) · English

![Windows x64](https://img.shields.io/badge/platform-Windows_x64-blue) ![MCP](https://img.shields.io/badge/protocol-MCP-green) ![MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**Gemini Gateway** is a lightweight local **MCP gateway solution** that gives remote-MCP-capable web and client agents (such as **Gemini Web** and **AWS Quick**) secure read/write access to local project files without uploading the entire repository, while coordinating with **ChatGPT / Dot** and local CLI tools.

- **100% official protocol stack, zero reverse engineering**: Built strictly on official remote MCP and standard OAuth flows—no private API reverse engineering, no cookie/session hijacking, no UI automation, and no quota/billing bypass—keeping your accounts within platform-supported integration paths with zero added ban/risk-control exposure.
- **Zero extra harness subscription quota consumption**: Reuse your existing web and client sessions directly. One Windows process serves two MCP channels (`/mcp`, `/gpt/mcp`), with separate per-project controls for file writes, shell commands, and local agent dispatch.
- **Built-in multi-agent workflows & task orchestration**: Ships with multi-team workflow presets (`dual-team` / `gemini-team`), **ChatGPT / Dot cross-channel review & handoff**, and **local CLI task dispatch** (with multi-model fan-out and same-write-domain serialization), letting you combine web controllers, Dot, and local CLI tools on complex tasks.
- **AWS Quick + Opus 5.5 (`smart` tier) ready**: Connect AWS Quick to this gateway to read and write local project files directly with **Opus 5.5 (`smart` tier)**. New AWS Quick accounts include **10 hours of usage quota** (counted by active usage time rather than a 10-hour wall-clock window; subject to current official terms), enabling low-cost, high-quality local coding workflows.
- **Ready out of the box (plus optional browser extension)**: **Windows x64 is the tier-one platform.** Core features work over standard remote MCP and the local loopback admin console (`127.0.0.1:8788/admin`) with no browser extension required; if you want the in-page Gemini Web status capsule, one-click start/stop, and passwordless OAuth helper, the open-source browser extension and Rust Native Host are also included (see [extension/README.md](extension/README.md)).

This independent community project is not an official product of, affiliated with, or endorsed by Google, OpenAI, AWS, or the Model Context Protocol (MCP) project. Names and trademarks, including Google Gemini, OpenAI ChatGPT, and AWS Quick, belong to their respective owners. MCP identifies the protocol used here.

## Start with the Windows release

1. Download the **Windows x64 release ZIP** from this project's Releases, not a source archive. Compare its SHA-256 (`Get-FileHash <downloaded-zip> -Algorithm SHA256`) with `SHA256SUMS.txt`. Extract the entire archive to a short path outside both **%TEMP%** and the installation directory. Extracted and installed file paths must stay under 260 characters.
2. Use 64-bit PowerShell. A first-time download of managed **CPython 3.12** needs internet access unless the appropriate uv-managed Python cache already exists. The ZIP includes `uv.exe` and a `wheelhouse` for local installation of Python packages. If Windows reports a missing `VCRUNTIME140.dll`, install the Microsoft Visual C++ 2015–2022 x64 runtime.
3. Double-click `Install.cmd` in the extracted folder, select your project, then open **http://127.0.0.1:8788/admin** on the gateway PC. Confirm the project path and leave it read-only for your first connection. The initial one-time setup link is for the local browser only.

**Where is the gateway password?** Without an environment override, the first run generates one. On the gateway PC, open `%LOCALAPPDATA%\GeminiGateway\state\data\credentials.json` in a local text editor (source default: `data/credentials.json`). Enter the `login_password` value only on your own gateway's login page. If you set `GATEWAY_LOGIN_PASSWORD`, use that value instead. Never paste the file, a screenshot or the password into chat, logs or an issue.

## Which port should I use?

```mermaid
flowchart LR
    A["Gemini · /mcp"] --> T["Your HTTPS tunnel"]
    B["ChatGPT / Dot · /gpt/mcp"] --> T
    T --> P["127.0.0.1:8787 · MCP / OAuth / health"]
    L["Browser on the gateway PC"] --> M["127.0.0.1:8788/admin · administration"]
```

Local use needs no tunnel. To connect a remote web client, use **Tailscale Funnel** or **Cloudflare Tunnel** and forward your HTTPS hostname **only to `http://127.0.0.1:8787`**. Set the gateway's `public_base_url` to that HTTPS origin, without a path or `/gpt`. Signing into Tailscale does not consent to a Funnel; skipping tunnel setup does not remove an existing mapping. For Cloudflare Tunnel, use the same loopback URL as the origin service.

**Never publish port 8788** through a tunnel, a reverse proxy or router port forwarding. The admin console has its own session and is for the browser on the gateway PC only.

## Connect Gemini or ChatGPT / Dot

Add a custom remote MCP server in a client that supports it. Choose OAuth, substitute your own HTTPS hostname below, then open the authorization page. Verify the hostname, enter the **gateway password** (not your Google or OpenAI password), approve the connection and return to the client.

| Client | MCP server URL | Console on the gateway PC |
|---|---|---|
| Gemini (A) | `https://<hostname>/mcp` | `http://127.0.0.1:8788/admin` |
| ChatGPT / Dot (B) | `https://<hostname>/gpt/mcp` | `http://127.0.0.1:8788/admin?channel=chatgpt` |

The OAuth scope is `gateway`. Clients supporting dynamic registration do not need manually supplied client secrets. Grants are scoped to a channel. Start with `list_projects` and read a non-sensitive file in the intended project. A normal client connection does not by itself authorize a Dot handoff. For cross-channel collaboration, verify the receiving connection and project authorization in the local console.

## Run from a source checkout

In PowerShell at the repository root, use 64-bit CPython 3.12, uv, stable Rust for MSVC and the corresponding C++ build tools. Replace the example project path with a directory that exists:

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -r requirements.txt "maturin>=1.7,<2.0"
.\scripts\build_gw_core.ps1
.\.venv\Scripts\python.exe main_v3.py --project-dir "C:\path\to\your-project" --public-base-url http://127.0.0.1:8787
```

This example is local-only. For remote clients, substitute your configured HTTPS origin for the last argument; keep the listener on loopback. See the [contribution guide](CONTRIBUTING.md) and [development quality gate](docs/DEV_QUALITY_GATE.md) for targeted tests.

## Permissions, tools and workflows

Switching the active project does not grant write access. Fresh installs default to `allow_write=false` (read-only); when upgrading from an older version whose existing settings.json lacks the `allow_write` key, the legacy default is `true`, so verify the write toggle in the local console after upgrading. Enable writes for the intended channel and project only when needed. Project file grants do not authorize general commands. Local dispatch also requires a CLI preset registered in `config.local.json` (`agent_presets`) plus the corresponding dispatch and execution controls. The local console's CLI Presets panel supports listing, connectivity testing, refreshing models, and deleting—it does not probe local binaries or provide a create/edit form. These application controls do not isolate a process from your Windows account.

Example `config.local.json` snippet (field names match `cli_presets.py`):

```json
{
  "enable_dispatch": true,
  "agent_presets": {
    "claude": {
      "exe": "claude",
      "args": ["-p"],
      "prompt_mode": "stdin",
      "timeout_s": 0,
      "model_flag": "--model",
      "default_models": ["claude-opus-4-6", "claude-sonnet-4-6"]
    },
    "codex": {
      "exe": "codex",
      "args": ["exec", "--json"],
      "prompt_mode": "stdin",
      "timeout_s": 0,
      "model_flag": "--model",
      "default_model": "gpt-5.3-codex"
    }
  }
}
```

`default_models` (up to 10 model IDs) takes precedence over `default_model`. When `dispatch_task` omits `model` and `default_models` lists multiple models, `model_flag` is required and tasks fan out per model: read-only tasks (`allowed_write_files=[]`) may run concurrently, while writable tasks (non-empty or omitted/`null` `allowed_write_files`) are mutually exclusive and overlapping write scopes are rejected.

The [tool catalog](README.md#mcp-工具清单) lists the union of both channels; the connected client's `tools/list` is authoritative for that connection. `workspace_snapshot` lists workflow names; `get_workflow_guide` retrieves the instructions for one. Choose [dual-team](workflows/dual-team.md) for flexible multi-party orchestration (combining any user-selected mix of authorized Dot handoffs, local CLI presets, or subagents) or [gemini-team](workflows/gemini-team.md) for a Gemini-only team with no Dot or local CLI requirement. A workflow describes roles; it grants no permissions. Optional skills: [gateway](skills/gemini-gateway/SKILL.md) and [orchestrator](skills/gw-orchestrator/SKILL.md).

## FAQ

- **421, or 404 only on channel B?** Match the hostname in the public origin to the actual tunnel. B uses `/gpt/mcp`; the public origin itself has no path.
- **Reads work but writes do not?** Check the channel and the project's write grant in the local console. Do not enable general commands just to edit a file.
- **Can I open the admin console from another computer?** No. Use the browser on the gateway PC; do not add port 8788 to your tunnel.
- **Do I need to update existing CLI presets after an upgrade?** Explicitly saved custom command arguments are not deleted. If a preset relied on the gateway to infer a model option, a model discovery command, or a timeout, the new version no longer fills those in. The local console only supports testing connectivity, refreshing models, and deleting presets (no probing or create/edit form); edit `agent_presets` in `config.local.json` (or ask an authorized agent) to set those fields explicitly.
- **What happens on upgrade or uninstall?** Let work on both channels finish before running the new version's installer. Run `Uninstall.cmd` from the installed copy to uninstall. Press Enter to keep state, credentials and backups; typing uppercase `DELETE` permanently removes them.

[License](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES) · [Security policy](SECURITY.md) · [Code of conduct](CODE_OF_CONDUCT.md)
