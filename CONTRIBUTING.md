# Contributing to Gemini Gateway

Thank you for your interest in contributing to Gemini Gateway.

## Development Prerequisites

- **OS**: Windows 10/11 x64
- **Python**: CPython `3.12` (required for `gw_core` ABI `cp312`)
- **Package manager**: [`uv`](https://docs.astral.sh/uv/) (recommended) or `pip`
- **Rust toolchain**: Stable Rust (`x86_64-pc-windows-msvc`) and `maturin` for `gw_core`
- **Git** and **Node.js** on `PATH`: the CI regression suite uses Git fixtures and runs Admin UI tests in Node.js.

## Local Setup

1. Copy the example configuration files if needed (`config.local.example.json` -> `config.local.json`, `projects.example.json` -> `projects.json`). Never commit local config files.
2. Create the virtual environment and install dependencies:
   ```powershell
   uv venv .venv --python 3.12
   uv pip install --python .venv\Scripts\python.exe -r requirements.txt "maturin>=1.7,<2.0"
   ```
3. Build the native Rust core (`gw_core`):
   ```powershell
   .\scripts\build_gw_core.ps1
   ```
4. Verify the native build gate:
   ```powershell
   .\.venv\Scripts\python.exe native_build.py --check
   ```

On normal Windows starts from a Git checkout with its own project venv, a
source-only fingerprint mismatch runs the same locked release build offline.
Matching builds are not rebuilt. The final startup check is always required.
If a rebuild exceeds the short startup preparation window (or another click
already started it), the gateway stays stopped; check `.venv/gw_core-build.log`
(latest build attempt only) and click Start again once the build finishes. This does not stop a running
instance, configure Git hooks, or compile anything in an installed release.
For a missing toolchain or offline dependency, use the explicit build above
after installing the development prerequisites.

## Running tests

Run commands from the repository root in PowerShell after building `gw_core`. Choose the test entry point that matches your checkout.

### Public source repository (no `native-host/` or `extension/`)

Run the single-source public test runner shared with the [CI workflow](.github/workflows/ci.yml). It discovers all `tests/test_*.py` modules automatically and excludes only tests that require private assets absent from the public source tree (never dropping mixed modules):

```powershell
.\.venv\Scripts\python.exe -B scripts\run_public_tests.py -v
```

Use `--list` to inspect the discovered public test count and excluded private-asset items without executing the suite.

CI also runs parallel static and Rust quality gates (`cargo test` / `cargo clippy -- -D warnings`, `node --check` on all JavaScript files, and the diff-scoped Ruff `E/F/B` gate via `scripts/ruff_diff_gate.py`).

### Full development repository (includes `native-host/` and `extension/`)

The full suite needs a compiled Rust Native Host for its black-box tests. Build it first in a development checkout that no running instance is using: the build replaces `native-host/gw_host.exe`. Run the test gate only after the build succeeds. No extension reload is needed for these tests, and skipped native tests count as failures.

```powershell
& {
  .\native-host\rebuild.ps1
  if (-not $? -or $LASTEXITCODE -ne 0) { throw 'Native Host build failed; tests not run.' }
  .\.venv\Scripts\python.exe -B native_build.py --tests
}
```

### Release export check (either Git checkout)

Run this check with a clean working tree. It exports and audits the files allowed from `HEAD`, not uncommitted changes.

```powershell
.\.venv\Scripts\python.exe -B scripts\export_release_tree.py --check-only
```

## Development Checkout Deployment

**单仓直跑（本机开发者可选）**：默认 `allow_self_edit` 为 `false`。要直接从源码仓运行并选它自身作为项目，在仓库的 `config.local.json` 中设置 `"allow_self_edit": true`（只认 JSON 布尔值，不接受 `"true"` 或 `1`），或在启动进程的环境中设置 `GATEWAY_ALLOW_SELF_EDIT=1`。非空环境变量优先，设为 `0` 可显式关闭。按 `README.md` 的源码开发步骤启动，将 `--project-dir` 指向当前仓库根目录。此开关由两个通道共享，管理台不提供设置入口。

只允许解析后的网关源码根目录本身作为例外，不放行其父目录或受保护的子目录。文件写入仍默认关闭，敏感路径和命令检查仍生效；是否允许向网关自身派发任务由 `allow_self_dispatch` 独立控制。

**双仓同步（可选）**：仅完整开发仓提供 scripts/sync-to-runtime.ps1，公开源码仓不包含此工具。要分开运行实例和开发仓，无需开启 `allow_self_edit`。仅限用户在本机从独立开发仓审核并执行，先加 `-DryRun` 查看差异，确认后再去掉该参数执行。默认目标为当前用户的 `~/.gemini/tools/gemini-gateway`，需要已有虚拟环境和新版宿主。新增源码先纳入 Git 索引，未提交的已跟踪文件也会同步。仅复制白名单源码，不镜像删除，删除和改名需另行核对。同步前核对运行仓的独立修改，覆盖前备份到临时目录。

如有 Rust 变化，确认后加 `-Rebuild`，必要时先在浏览器停用扩展释放宿主。脚本通过管理会话请求空闲停机，更新后启动并检查双通道健康及管理页。只支持由新版宿主启动的在线实例，其他实例请先正常退出。扩展有改动时在浏览器重新加载并刷新网页。

## Contribution Guidelines

- Keep changes focused, minimal, and covered by unit tests.
- Never commit secrets, personal machine paths, drive-letter paths in examples, runtime databases (`*.db`), `config.local.json`, `projects.json`, `data/`, `data-gpt/`, `runtime/`, `.venv/`, or prebuilt binaries such as `native-host/gw_host.exe`.
- Changes under `gw_core/` must keep `gw_core/Cargo.lock` up to date, preserve raw LF line endings, and pass `native_build.py --check`.
- Changes to public source structure must keep `scripts/export_release_tree.py` whitelist/audit rules in sync.
- See the [development quality gate](docs/DEV_QUALITY_GATE.md) for guidance on testing individual changes.

## License

By contributing, you agree that your contributions will be licensed under the same license as this repository (see [LICENSE](LICENSE)).
