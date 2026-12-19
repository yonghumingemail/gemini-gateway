# Gemini Gateway

简体中文 · [English](README_EN.md)

![Windows x64](https://img.shields.io/badge/platform-Windows_x64-blue) ![MCP](https://img.shields.io/badge/protocol-MCP-green) ![MIT](https://img.shields.io/badge/license-MIT-lightgrey)

重点：如果在gemini网页端使用，一定要在任务模式中使用，不要在对话模式中使用
**Gemini Gateway** 是一套轻量级本机 **MCP 网关解决方案**，让支持远程 MCP 的网页端与客户端 Agent（如 **Gemini 网页端**、**AWS Quick** 等）直接获得安全读写本机项目文件的能力，无需把整个代码仓库打包上传；同时可与 **ChatGPT / Dot** 及本机 CLI 工具协同编排。

- **纯官方标准技术路线，0 逆向、0 额外风控风险**：完全基于各平台官方开放的**标准远程 MCP 协议与 OAuth 授权机制**接入，不逆向私有接口、不抓取或劫持账号 Cookie、不模拟网页操作、不绕过官方计费与限额策略，合规复用既有会话，避免非官方外挂带来的封号与风控隐患。
- **Harness 端 0 额外订阅额度消耗**：直接复用你已有的网页端与客户端会话，一个 Windows 进程提供两个 MCP 通道（`/mcp`、`/gpt/mcp`），文件写入、命令执行与任务派发均按项目粒度按需授权。
- **内置多端协作与任务编排**：自带多端团队工作流（`dual-team` / `gemini-team`）、**ChatGPT / Dot 跨端审查与派发**及**本机 CLI 工具任务派发**（支持多模型扇出与同写域互斥保护），可自由组合网页端主控、Dot 与本地 CLI 工具协同推进复杂开发任务。
- **AWS Quick + Opus 5.5（`smart` 档位）联动**：AWS Quick 接入本网关后，可直接调用 **Opus 5.5（`smart` 档位）** 读写本机项目代码；AWS Quick 账号注册即赠 **10 小时使用额度**（按实际使用时长扣减，非注册后限时 10 小时，具体以官方最新政策为准），可低成本体验高质量的本地代码协作。
- **开箱即用（含可选浏览器扩展）**：**Windows x64 是一级支持平台**；核心网关通过标准远程 MCP 协议与本机回环管理台（`127.0.0.1:8788/admin`）即可独立工作，无需强制安装扩展；如需在 Gemini 网页端内嵌状态胶囊、一键启停与免填口令，也可选装本仓附带的开源浏览器扩展与 Rust Native Host（见 [extension/README.md](extension/README.md)）。

这是独立的社区项目，非 Google、OpenAI、AWS 或 Model Context Protocol（MCP）项目的官方产品，未获上述各方背书。Google Gemini、OpenAI ChatGPT、AWS Quick 等名称和商标归各自权利人所有；MCP 指本项目使用的协议。

## 发行包：三步启动

> 完整图文安装步骤、HTTPS 隧道配置与常见排错见 [安装与配置指南](docs/INSTALL.md)。

1. 从本项目 Releases 选择 **Windows x64 发行 ZIP**，不要选 Source code。用 `Get-FileHash <下载的ZIP> -Algorithm SHA256` 与发布页的 `SHA256SUMS.txt` 对照。将 ZIP 完整解压到 **%TEMP% 和安装目录以外**的短路径；解压及安装路径均须短于 260 个字符。
2. 使用 64 位 PowerShell。首次获取托管 **CPython 3.12** 需要联网，已有相应 uv 托管 Python 缓存则可复用。包内自带 `uv.exe` 和 `wheelhouse`，Python 包从本地安装。若报缺失 `VCRUNTIME140.dll`，安装 Microsoft Visual C++ 2015–2022 x64 运行库。
3. 双击解压目录中的 `Install.cmd`，按提示选项目，在本机打开 **http://127.0.0.1:8788/admin**。核对项目路径，先保持默认只读。首次自动打开的一次性引导链接只在本机使用。

**本机登录口令怎么找？** 未设置环境口令时，首次启动会生成凭据。请在运行网关的电脑上，用本机文本编辑器打开 `%LOCALAPPDATA%\GeminiGateway\state\data\credentials.json`（源码默认 `data/credentials.json`），读取 `login_password`，只在自己网关的登录页输入。若设置了 `GATEWAY_LOGIN_PASSWORD`，使用该值。不要把文件、截图或口令贴进聊天、Issue 或日志。

升级前等两通道作业结束，再从新版解压目录运行安装程序。卸载用安装目录的 `Uninstall.cmd`：回车默认保留状态、凭据与备份；确认不再需要这些数据时才输入大写 `DELETE`。

## 两个端口怎么连

```mermaid
flowchart LR
    A["Gemini · /mcp"] --> T["自己的 HTTPS 隧道"]
    B["ChatGPT / Dot · /gpt/mcp"] --> T
    T --> P["127.0.0.1:8787 · MCP / OAuth / 健康检查"]
    L["本机浏览器"] --> M["127.0.0.1:8788/admin · 管理台"]
```

- **只在本机使用**：不需要隧道。远程网页客户端不能用你电脑的回环地址访问服务。
- **要接远程网页客户端**：选 Tailscale Funnel 或 Cloudflare Tunnel，将自己的 HTTPS 主机名**只转发到 `http://127.0.0.1:8787`**。使用 Funnel 时，登录 Tailscale 不代表已同意开通；跳过安装器的隧道设置也不会删除已有转发。使用 Cloudflare Tunnel 时，把该主机名的源服务设为同一地址。把网关 `public_base_url` 配为同一 HTTPS 根地址，不带路径或 `/gpt`。
- **严禁公开 8788**：不要为管理端口添加隧道、路由器端口映射或反向代理。管理台只在本机回环访问，使用独立会话，与 OAuth 登录会话分开。

## 接入 Gemini 或 ChatGPT / Dot

在支持远程 MCP 的客户端添加自定义服务器，选 OAuth，将下表中的域名替换为你自己的 HTTPS 主机名。在浏览器核对授权页域名，输入**网关口令**，确认连接后返回客户端。不要在网关输入 Google 或 OpenAI 账号密码。

| 客户端 | MCP URL | 本机管理台 |
|---|---|---|
| Gemini（A） | `https://<域名>/mcp` | `http://127.0.0.1:8788/admin` |
| ChatGPT / Dot（B） | `https://<域名>/gpt/mcp` | `http://127.0.0.1:8788/admin?channel=chatgpt` |

OAuth 授权范围为 `gateway`；支持动态注册的客户端不用手填客户端密钥。两通道共用状态数据库，OAuth 授权按通道隔离。授权后先调用 `list_projects` 核对别名，再读取项目内一个无敏感内容的文件。只想接 Gemini 时不必授权 Dot。需要跨端交接时，在管理台核对 Dot 连接与授权项目；普通连接不等于同意委派任务。

## 从源码启动（开发者）

在 Git 仓库根目录打开 PowerShell。需要 64 位 CPython 3.12、uv、稳定版 Rust 的 MSVC 工具链和相应编译工具。将示例项目路径替换为本机**确实存在**的目录：

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -r requirements.txt "maturin>=1.7,<2.0"
.\scripts\build_gw_core.ps1
.\.venv\Scripts\python.exe main_v3.py --project-dir "C:\path\to\your-project" --public-base-url http://127.0.0.1:8787
```

上例仅在本机使用。连接远程客户端时，把最后一个参数换成已经配置的 HTTPS 根地址，监听仍保持回环。

## 常见问题（FAQ）

- **地址可达却返回 421，或者只有 B 返回 404？** 先确认隧道使用的域名与 `public_base_url` 一致；只有 B 出错时，核对是否使用了 `/gpt/mcp`。
- **能读不能写？** 先核对当前通道、目标项目与写权限，不要为了改一个文件去打开通用命令。新增工具先同步工具列表，无需只因文档变化就重新关联。
- **管理台为什么不能从另一台电脑打开？** 这是双端口隔离的设计。直接在运行网关的电脑上打开管理台，不要把 8788 加进隧道。
- **升级后，旧 CLI 预设要重新配置吗？** 已显式保存的自定义命令参数不会被删除。若旧预设依赖网关自动推断模型选项、模型查询命令或超时，新版不再补齐这些设置。当前管理台「CLI 预设」仅支持查看已登记预设、测试连通、刷新模型列表与删除（不提供本机探测或新建/编辑表单）；如需补齐或修改预设，请在 `config.local.json` 的 `agent_presets` 中显式配置，或通过已授权的 Agent 对话修改。

## 项目与权限

在管理台「设置 → 项目与权限」先选通道。**切换主项目不会授予写权限。** 文件工具使用当前项目或 `list_projects` 中的项目别名，文件路径相对项目根目录。

- **当前与默认目录**：「切换」只改当前通道，「设为默认」供后续启动使用。开发时可用 `--project-dir` 明确指定目录；不需要为换项目而重装。
- **网页连接写入**：新装默认 `allow_write=false`（全局只读）。从旧版升级时，若已有状态目录下的 settings.json 存在但缺少 `allow_write` 键，为兼容旧行为会缺省视为 `true`（升级后建议在管理台显式核对并保存写开关状态）。需要写入时，打开该通道的「写权限」总开关，再为目标项目点「开启写权限」。对可识别的网页连接，主项目和旧 `*` 都不算明确授写。授权绑定项目的实际根目录：A 可覆盖 A/B 的文件，不包含同名前缀的 AB。改绑目录后须重新核对并授权；遇到 `WEB_FS_STALE`，刷新后重新确认，不要反复点。
- **旧名单迁移**：旧连接仍有独立写名单时，确认合并前只取两边实际目录的交集。先看管理台的新增、移除和失效项，再决定是否按通道一次合并。
- **实际能力**：「项目与权限」分别显示当前项目和各项目的读、写、Git、命令、验收、派发能力。子项目继承文件写权限，不因此获得执行权限。通用命令另受 `exec_armed` 控制；命令检查不是系统沙箱。需本地 Agent 派发时，先在 `config.local.json` 的 `agent_presets` 中登记本机 CLI 预设（管理台「CLI 预设」仅支持测试连通、刷新模型与删除，不提供本机探测或新建/编辑表单），再开启 `enable_dispatch` 并确认执行权限。

## MCP 工具清单

以下是两通道的并集，不是每个客户端同时可见的列表。以当前连接的 `tools/list` 和工具参数定义为准。项目工具默认使用主项目；跨项目时用 `list_projects` 返回的别名。Dot 审查要求显式项目。

| 用途 | 工具 | 怎么用 |
|---|---|---|
| 定位 | `list_projects`、`workspace_snapshot` | 查看别名、实际可写状态、项目概览和工作流目录 |
| 工作流 | `get_workflow_guide` | 用 `name` 读预设全文及来源，留空查看可用名称 |
| 探索 | `list_files`、`search_files`、`read_file`、`read_files`、`outline_file` | 列目录、搜索、读文件或大纲 |
| 符号 | `find_symbol` | 按项目查询跨文件符号 |
| 版本 | `git_inspect`、`git_diff`、`git_status`、`git_history` | 只读查看仓库与变更 |
| 修改 | `edit_file`、`batch_edit`、`write_file`、`write_note` | 局部替换、批量编辑、文件写入或任务单 |
| 整理 | `move_file`、`delete_file`、`undo_edit` | 移动、软删除与撤回 |
| 验收 | `list_verify_profiles`、`run_verify` | 查看和运行已配置的白名单预设 |
| 执行 | `run_command`、`job_output`、`job_list`、`job_kill` | 启动命令，读取、列出或终止作业 |
| 可选派发 | `dispatch_task`、`get_task_status`、`interrupt_task` | 仅在启用派发时注册 |
| A 发给 Dot | `wake_dot_review`、`get_dot_review_status` | 经官方 MCP 事件交接，不依赖扩展；后台用原项目和原键轮询，`result_ready=true` 才有结果 |

## 工作流预设

`workspace_snapshot.workflows` 仅列名称、摘要和来源。需要多方协作编排（不限数量，由用户指定 Dot、本机 CLI 预设或子代理组合）时，用 `get_workflow_guide(name="dual-team")` 读[多方协作团队](workflows/dual-team.md)；只想在 Gemini 网页端分工，用 `get_workflow_guide(name="gemini-team")` 读[纯 Gemini 团队](workflows/gemini-team.md)，无需 Dot 或本机 CLI。工作流只是资料，不改变当前工具可见性、权限或审批。

`skills/gw-orchestrator/` 是随开源仓库分发的标准 Agent Skill 包，提供通用角色卡和团队模板。支持 Agent Skills 的客户端可按需导入，也可直接参考模板。

日常切换团队时，把个人或项目专属的预设写成 UTF-8 Markdown，放到 `%LOCALAPPDATA%\GeminiGateway\state\workflows`（可用 `GW_USER_WORKFLOWS_DIR` 覆盖），不写入开源仓库。**两个通道的所有已连接客户端都能读取这些工作流**，不要放秘密或私人笔记。

在文件头（frontmatter）的两行 `---` 之间各写一行 `name` 和 `summary`。名称只用小写字母、数字和分隔用的连字符。发任务时直接指定 `name`，不必记文件名。用户工作流优先于同名内置预设；修改或移除后，下次查询即生效，无需重启。

## 配置与日常运行

按需参考 [本机配置模板](config.local.example.json) 和 [项目模板](projects.example.json)。通常在管理台修改项目、预设和开关，不直接编辑运行时状态。各入口实际读取顺序见 [配置加载](config.py) 和 [双通道启动](main_v3.py)。

| 目的 | 常用入口 |
|---|---|
| 安装与卸载 | 发行包用 `Install.cmd`、`Uninstall.cmd`；Git 源码按上面的开发步骤运行 `main_v3.py` |
| 登录 Windows 时静默启动 | `.\autostart.ps1` 安装计划任务；`-Status` 查看、`-Run` 运行、`-Uninstall` 卸载 |
| 定位地址和目录 | `GATEWAY_PUBLIC_BASE_URL`、`GATEWAY_PORT`、`GATEWAY_PROJECT_DIR`、`GATEWAY_DATA_DIR`、`GATEWAY_DATA_DIR_B` |
| 明确覆盖启动选择 | `GATEWAY_ALLOW_WRITE`、`GATEWAY_EXEC_ARMED`、`GATEWAY_ENABLE_DISPATCH`；如重启后状态和界面不一致，先查环境变量和 `auto_arm_exec` |
| 调整等待与并发 | `sync_wait_s`、`poll_wait_max_s`、`job_timeout_max_s`、`max_channel_concurrent`、`max_global_concurrent`，取值范围看模板和加载器 |

换机只带源码和依赖锁。请在目标机重新配置项目和凭据。发行版启动排错可查看 `%LOCALAPPDATA%\GeminiGateway\state\autostart.log` 和同目录的 `gateway.log`。

### CLI 预设与多模型配置示例（`config.local.json`）

当前管理台「CLI 预设」面板只展示已登记预设并支持**测试连通**、**刷新模型**与**删除**（无本机探测与新建/编辑表单）。新增或修改预设请编辑 `config.local.json` 中的 `agent_presets`（内置规格字段见 `cli_presets.py`），例如：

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
    },
    "gemini": {
      "exe": "gemini",
      "args": ["-p"],
      "prompt_mode": "stdin",
      "timeout_s": 0,
      "model_flag": "-m",
      "default_model": "gemini-2.5-pro"
    }
  }
}
```

- `default_models`（最多 10 个模型 ID）优先于 `default_model`；未显式传入 `model` 且 `default_models` 含多个模型时，必须配置 `model_flag`，`dispatch_task` 会按模型扇出多路子任务。
- **写域隔离规则**：扇出为只读任务（`allowed_write_files=[]`）时允许多个模型并发；可写任务（非空 `allowed_write_files` 或省略/`null`）遵循写域互斥，同一写域不会并发放行给多个模型。

## 更新与验收

- 升级前请等待两个通道的任务结束，再从新版本解压目录运行 `Install.cmd`。如果状态恢复失败，程序不会自动重启，请按安装日志提示核对备份和失败副本。
- 验证源码改动时，先按[开发质量门禁](docs/DEV_QUALITY_GATE.md)选对应单测；公开源码的测试入口见[贡献指南](CONTRIBUTING.md)。
- [verify_all.py](verify_all.py) 使用真实网关和授权流程。分别运行 `--channel a`、`--channel b` 验证 OAuth 与本机管理会话。`--no-register` 尝试复用已有验收客户端。脚本按 `--state-dir`、`GW_STATE_DIR`、发行版状态目录、源码目录的顺序定位凭据。公网联调时用 `--base` 指定自己管理的 HTTPS 根地址，脚本会向该地址提交登录口令。

## 核心文件

| 按修改目标定位 | 职责 |
|---|---|
| `main_v3.py`、`gateway_host.py`、`server.py` | 进程、通道分流、MCP 装配 |
| `config.py`、`public_url.py`、`oauth_provider.py`、`v3_state/oauth_repo.py` | 配置、公网地址、授权与刷新 |
| `admin/web_fs_access.py`、`admin/projects_store.py`、`path_guard.py` | 通道项目授权、项目登记与路径边界 |
| `fs_read.py`、`fs_git.py`、`fs_write.py`、`fs_backup.py` | 读取、Git、写入与撤回 |
| `v3_state/`、`v3_index/`、`gw_core/` | 持久化、索引与原生加速 |
| `jobs.py`、`exec_guard.py`、`verify_runner.py`、`agent_dispatch.py`、`cli_presets.py` | 作业、执行、验收、派发与预设 |
| `admin/router.py`、`admin_static/v2/` | 管理接口与面板 |
| `admin/dot_access.py` | Dot 审查授权、任务交接与结果验真 |
| `admin/mcp_events.py`、`admin/mcp_event_delivery.py` | 官方事件订阅与投递 |
| `backend_fingerprint.py`、`admin/idle_update.py` | 实载指纹与空闲交接 |

给 Agent 的按需入口与运行注意事项见 [AGENTS.md](AGENTS.md)。

## 开源合规与安全

- 许可证：[LICENSE](LICENSE) · 第三方声明：[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)
- 安全策略：[SECURITY.md](SECURITY.md) · 贡献指南：[CONTRIBUTING.md](CONTRIBUTING.md) · 行为准则：[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- 便携工作流 Skill：[skills/gemini-gateway/SKILL.md](skills/gemini-gateway/SKILL.md)
- 多角色编排 Skill（声明式多角色编排与团队预设）：[skills/gw-orchestrator/SKILL.md](skills/gw-orchestrator/SKILL.md)
