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

## Contribution Guidelines

- Keep changes focused, minimal, and covered by unit tests.
- Never commit secrets, personal machine paths, drive-letter paths in examples, runtime databases (`*.db`), `config.local.json`, `projects.json`, `data/`, `data-gpt/`, `runtime/`, `.venv/`, or prebuilt binaries such as `native-host/gw_host.exe`.
- Changes under `gw_core/` must keep `gw_core/Cargo.lock` up to date, preserve raw LF line endings, and pass `native_build.py --check`.
- Changes to public source structure must keep `scripts/export_release_tree.py` whitelist/audit rules in sync.
- See the [development quality gate](docs/DEV_QUALITY_GATE.md) for guidance on testing individual changes.

## License

By contributing, you agree that your contributions will be licensed under the same license as this repository (see [LICENSE](LICENSE)).
