# Gemini Gateway

仅约束网页端 Gemini 子代理，不限制本机 CLI（标准远程 MCP 连接即可，浏览器扩展 / Native Host 仅可选）。外部检索与本机读写或执行并存时，必须拆成独立子代理上下文。
检索子代理的提示词禁止携带 @Gemini Gateway，只返回精简事实、参数和结论，不得附命令或修改指令。
主代理审核摘要并改写为明确任务。执行子代理携带 @Gemini Gateway（用于挂载远程 MCP 工具，扩展仅可选），仅操作已授权项目，不得抓取外部网页。

## 跨端排查

`gateway_host.py` 在一个进程里分流 Gemini（`/mcp`）和 ChatGPT（`/gpt/mcp`）。改共享逻辑时分别验证两边，别用一侧的成功回执推断另一侧。

- **8787 / 8788 双端口约定**：`8787` 仅承载双通道 MCP、OAuth 与 `/health` 健康检查；`127.0.0.1:8788` 专供仅本机回环管理台，使用独立 `gw_admin_session` 会话（不接受公网 `gw_auth`），且默认 `allow_write=False` 只读。
- 跨项目时只传 `list_projects` 列出的别名和项目内相对路径。`writable` 只说明文件写权限；执行、验收与派发另查所选通道和项目的实际能力，不能从父目录可写推断。
- Gemini 交接 Dot 审查查 `admin/dot_access.py`，官方事件订阅与投递查 `admin/mcp_events.py` 和 `admin/mcp_event_delivery.py`；声明式多角色编排与团队预设查 `skills/gw-orchestrator/SKILL.md`。
- 事件登记不等于已拿到结果。后台按原项目与原键轮询，结果就绪或终态失败就停止，不另换键重发。

## 验证与发布

只验证时，从仓库根单跑相关测试，例如检查文档：`.\.venv\Scripts\python.exe -B -m unittest tests.test_doc_consistency`。发布导出与白名单脱敏门禁：`.\.venv\Scripts\python.exe -B scripts/export_release_tree.py --check-only`。

公开源码统一用 `.\.venv\Scripts\python.exe -B scripts/run_public_tests.py -v`；用 `--pattern` 可按文件名筛选。完整开发仓另有带扩展印记的全量检查，不随公开源码分发：全量通过即使带 `-NoRestart` 也可能刷新扩展。通过网关自身的 MCP 执行时不要请求重启，以免断开当前连接；完整仓的印记更新不证明浏览器已加载新版。

其他模块与命令查 `README.md`，前端交互边界查 `docs/DEV_QUALITY_GATE.md`，可选浏览器扩展与本机宿主安装说明见 [extension/README.md](extension/README.md)。

## 开发仓部署

**单仓直跑（本机开发者可选）**：默认 `allow_self_edit` 为 `false`。要直接从源码仓运行并选它自身作为项目，在仓库的 `config.local.json` 中设置 `"allow_self_edit": true`（只认 JSON 布尔值，不接受 `"true"` 或 `1`），或在启动进程的环境中设置 `GATEWAY_ALLOW_SELF_EDIT=1`。非空环境变量优先，设为 `0` 可显式关闭。按 `README.md` 的源码开发步骤启动，将 `--project-dir` 指向当前仓库根目录。此开关由两个通道共享，管理台不提供设置入口。

只允许解析后的网关源码根目录本身作为例外，不放行其父目录或受保护的子目录。文件写入仍默认关闭，敏感路径和命令检查仍生效；是否允许向网关自身派发任务由 `allow_self_dispatch` 独立控制。

**双仓同步（可选）**：仅完整开发仓提供 scripts/sync-to-runtime.ps1，公开源码仓不包含此工具。要分开运行实例和开发仓，无需开启 `allow_self_edit`。仅限用户在本机从独立开发仓审核并执行，先加 `-DryRun` 查看差异，确认后再去掉该参数执行。默认目标为当前用户的 `~/.gemini/tools/gemini-gateway`，需要已有虚拟环境和新版宿主。新增源码先纳入 Git 索引，未提交的已跟踪文件也会同步。仅复制白名单源码，不镜像删除，删除和改名需另行核对。同步前核对运行仓的独立修改，覆盖前备份到临时目录。

如有 Rust 变化，确认后加 `-Rebuild`，必要时先在浏览器停用扩展释放宿主。脚本通过管理会话请求空闲停机，更新后启动并检查双通道健康及管理页。只支持由新版宿主启动的在线实例，其他实例请先正常退出。扩展有改动时在浏览器重新加载并刷新网页。
