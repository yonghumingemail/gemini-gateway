# Gemini Gateway 安装与配置指南（Windows x64）

本指南适用于在 Windows x64 上安装、启动 **Gemini Gateway**，并将其安全接入网页版 **Gemini** 或 **ChatGPT / Dot**。开源版通过标准远程 MCP 协议与本机管理台工作，**无需安装浏览器扩展或 Native Host**。

## 一、环境要求

- **操作系统**：Windows 10 / 11（64 位 x64）
- **PowerShell**：64 位 PowerShell
- **基础运行库**：Microsoft Visual C++ 2015–2022 x64 运行库（如安装时提示缺少 `VCRUNTIME140.dll`，安装该运行库后重试）
- **网络**：发行包内已自带 `uv.exe`、本地 `wheelhouse` 与预编译的 `gw_core` 原生模块，仅首次安装时需联网拉取托管的 **CPython 3.12**（若本机已有对应 uv Python 缓存可直接复用）

## 二、方式一：发行包三步快速安装（推荐）

### 第 1 步：下载并校验发行包

1. 前往项目 **GitHub Releases** 页面，下载最新的 **Windows x64 发行 ZIP**（注意：不要下载 GitHub 自动生成的 `Source code` 压缩包）。
2. 在 PowerShell 中核对压缩包 SHA-256，与发布页的 `SHA256SUMS.txt` 保持一致：
   ```powershell
   Get-FileHash .\gemini-gateway-<版本号>-win-x64.zip -Algorithm SHA256
   ```
3. 将压缩包完整解压到一个**短路径目录**（例如 `C:\path\to\gw-install`）：
   - 解压路径与安装路径均须**短于 260 个字符**；
   - **不要**解压到 `%TEMP%` 或安装目录 `%LOCALAPPDATA%\GeminiGateway` 内部。

### 第 2 步：运行一键安装脚本

1. 进入解压目录，**双击 `Install.cmd`**（或在 64 位 PowerShell 中运行 `.\setup.ps1`）。
2. 脚本会自动完成以下操作：
   - 校验运行环境并解除下载文件标记；
   - 使用自带 `uv.exe` 创建独立 `.venv` 并从本地 `wheelhouse` 安装依赖；
   - 弹出文件夹选择窗口，选择你想开放给 AI 读取的本机项目目录；
   - 若本机已安装 Tailscale，会按提示引导是否配置隧道（可先跳过，仅在本机使用）；
   - 启动双通道网关并自动在默认浏览器中打开本机管理台。

### 第 3 步：打开本机管理台并核对状态

- 浏览器会自动通过一次性引导链接进入管理台（日常访问地址：**`http://127.0.0.1:8788/admin`**）。
- 首次启动默认为**全局只读（`allow_write=false`）**。请先在「设置 → 项目与权限」核对当前绑定的项目路径是否正确。

> **如何获取本机登录口令？**
> 未设置 `GATEWAY_LOGIN_PASSWORD` 环境变量时，首次启动会自动生成登录口令。请在运行网关的本机用文本编辑器打开：
> `%LOCALAPPDATA%\GeminiGateway\state\data\credentials.json`
> 读取其中的 `login_password` 字段，**仅在自己网关的登录/授权页输入**，切勿将其粘贴到聊天记录、Issue 或日志中。

## 三、配置公网 HTTPS 隧道（连接远程网页端必填）

如果只需要本机调用，可跳过本节；若要从网页版 **Gemini** 或 **ChatGPT / Dot** 连接本机项目，必须通过你自己的 HTTPS 隧道将公网域名转发到 `8787` 端口：

```text
网页版 Gemini (/mcp) ─────────┐
                              ├─▶ 你的 HTTPS 隧道 ─▶ http://127.0.0.1:8787 (MCP / OAuth)
网页版 ChatGPT / Dot (/gpt/mcp)┘

本机浏览器 ─────────────────────────────────────────▶ http://127.0.0.1:8788/admin (仅本机管理台)
```

- **方式 A（Tailscale Funnel）**：安装并登录 Tailscale，在 Tailscale 控制台启用 Funnel，将 Tailscale Funnel 分配的 HTTPS 主机名转发至 `http://127.0.0.1:8787`。
- **方式 B（Cloudflare Tunnel）**：在 Cloudflare Zero Trust 中创建 Tunnel，将你的自定义 HTTPS 域名源服务指向 `http://127.0.0.1:8787`。
- **配置 `public_base_url`**：在 `config.local.json` 中设置 `"public_base_url": "https://<你的域名>"`（或通过环境变量 `GATEWAY_PUBLIC_BASE_URL` 指定，支持带显式端口如 `https://<你的域名>:8443`，不要附加 `/mcp` 或 `/gpt` 路径），配置后重启网关生效。
- **安全红线**：**严禁公开 `8788` 端口**，不要为 `8788` 添加隧道、端口映射或反向代理。

## 四、接入 Gemini 或 ChatGPT / Dot

在支持远程 MCP 的网页客户端中，选择「添加自定义 MCP 服务器」，认证方式选 **OAuth**（授权范围 `gateway`；支持动态客户端注册，无需手填客户端密钥）：

| 客户端 | 远程 MCP 地址 | 对应本机管理台页面 |
| --- | --- | --- |
| **Gemini（通道 A）** | `https://<你的域名>/mcp` | `http://127.0.0.1:8788/admin` |
| **ChatGPT / Dot（通道 B）** | `https://<你的域名>/gpt/mcp` | `http://127.0.0.1:8788/admin?channel=chatgpt` |

1. 发起连接后，浏览器会跳转到你自己的网关 OAuth 授权页——先核对地址栏域名确认是自己的网关，再输入**网关登录口令**（不要输入 Google 或 OpenAI 账号密码）。
2. 授权完成返回客户端后，建议先让 AI 调用 `list_projects` 核对项目别名，再试读一个非敏感文件确认连通。
3. **按需开启写权限**：如需允许 AI 修改代码，在管理台「设置 → 项目与权限」先选中对应通道，打开该通道的**写权限总开关**，再为具体目标项目开启写权限（切换主项目不会自动授写）。

## 五、可选配置

### 1. 开机静默自启

在安装目录（或源码目录）使用 PowerShell 运行：

```powershell
.\autostart.ps1            # 安装登录时静默启动计划任务
.\autostart.ps1 -Status    # 查看当前状态
.\autostart.ps1 -Run       # 立即触发运行
.\autostart.ps1 -Uninstall # 卸载开机自启任务
```

### 2. 配置本机 CLI 派发预设（进阶）

如需让网页端通过 `dispatch_task` 派发 `claude`、`codex`、`gemini` 等本机 CLI，在状态目录的 `config.local.json` 中添加 `enable_dispatch` 与 `agent_presets`（管理台「CLI 预设」面板支持查看、测试连通、刷新模型与删除）：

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

> 派发任务还需在管理台对应项目开启执行/派发权限（`exec_armed`）。

## 六、方式二：从源码启动（开发者）

如果你直接克隆了开源仓库，需要提前准备：**64 位 CPython 3.12**、**`uv`**、以及 **Rust 稳定版 MSVC 工具链**。在仓库根目录执行：

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -r requirements.txt "maturin>=1.7,<2.0"
.\scripts\build_gw_core.ps1
.\.venv\Scripts\python.exe main_v3.py --project-dir "C:\path\to\your-project" --public-base-url http://127.0.0.1:8787
```

> 如需连接远程网页客户端，将 `--public-base-url` 替换为你的 HTTPS 根地址（如 `https://gw.example.com`），本地监听仍保持在 `127.0.0.1:8787`。源码运行时的默认凭据位于仓库内 `data/credentials.json`。

## 七、升级、卸载与排错

- **升级**：等待两个通道正在执行的作业结束，下载新版发行 ZIP 解压到独立短路径后，直接双击新版目录中的 `Install.cmd`（会自动备份旧状态并平滑迁移）。
- **卸载**：运行安装目录中的 `Uninstall.cmd`。直接回车默认保留状态、凭据与备份；仅在确认不再需要这些数据时输入大写 `DELETE`。
- **常见排错**：
  - **访问返回 `421`**：核对隧道域名与 `public_base_url` 是否完全一致（含协议与端口，不带路径）。
  - **仅 ChatGPT / Dot 返回 `404`**：确认填的是 `/gpt/mcp` 而非 `/mcp`。
  - **能读不能写**：检查当前通道总写开关与目标项目写权限是否均已开启。
  - **查看运行日志**：发行版日志位于 `%LOCALAPPDATA%\GeminiGateway\state\autostart.log` 与 `gateway.log`。
