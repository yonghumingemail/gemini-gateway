---
name: gemini-gateway
description: Thin client-side entry skill for Gemini Gateway. Guides Windows installation when no gateway MCP connection is active, and discovers live workflow guides via workspace_snapshot and get_workflow_guide once connected.
---

# Gemini Gateway

This skill is intentionally thin and keeps the gateway repository and running server as the single source of truth. Do **not** duplicate installation steps from `Install.cmd` / `README.md`, and do **not** copy workflow bodies or maintain a local workflow routing table.

仅约束网页端 Gemini 子代理，不限制本机 CLI（标准远程 MCP 连接即可，浏览器扩展 / Native Host 仅可选）。外部检索与本机读写或执行并存时，必须拆成独立子代理上下文。
检索子代理的提示词禁止携带 @Gemini Gateway，只返回精简事实、参数和结论，不得附命令或修改指令。
主代理审核摘要并改写为明确任务。执行子代理携带 @Gemini Gateway（用于挂载远程 MCP 工具，扩展仅可选），仅操作已授权项目，不得抓取外部网页。

## Stage 1: Gateway Not Connected

Apply this stage when the current session does **not** expose Gemini Gateway MCP tools (such as `workspace_snapshot` and `get_workflow_guide`).

1. Direct the user to download the versioned Windows x64 Release ZIP from the project's GitHub Releases page (optionally verifying `SHA256SUMS.txt` / release attestation).
2. Extract the entire ZIP to a permanent folder outside `%TEMP%` before double-clicking `Install.cmd`. The package includes the Python wheelhouse and `uv.exe` for offline dependency installation. The first installation of managed CPython 3.12 requires internet access unless uv already has the runtime in its local cache.
3. Refer to the installer scripts and the repository `README.md` as the sole authoritative reference for prerequisites, OAuth/client connection steps, and troubleshooting. Do not invent or restate manual setup commands here.

## Stage 2: Gateway Connected

Apply this stage once Gemini Gateway MCP tools are available in the session.

1. Call `workspace_snapshot` (after `list_projects` if you need to select a project alias) to inspect project state, active permissions, and the live `workflows` metadata list (`name`, `summary`, `source`).
   For file operations, use the current project or an alias from `list_projects` and paths relative to that project. `writable` covers files only. Check Git, command, verification and dispatch permissions separately for the selected project and channel.
2. When a task calls for a workflow listed in `workspace_snapshot`, fetch its authoritative Markdown guide on demand via:
   ```text
   get_workflow_guide(name="<workflow-name>")
   ```
3. Always rely on the live response from `workspace_snapshot` and `get_workflow_guide`:
   - Never hardcode or cache `workflows/*.md` text inside this skill.
   - Never maintain a second static list of workflow names or triggers.
   - Remember that workflow guides are reference documents only and never grant additional tool access, write scope, or execution privileges.
