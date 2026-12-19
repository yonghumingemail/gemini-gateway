# Run explicitly, only after the gateway has been stopped. Never stop it here.
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Venv = Join-Path $RepoRoot ".venv"
$Python = Join-Path $Venv "Scripts\python.exe"
$Maturin = Join-Path $Venv "Scripts\maturin.exe"
$Validator = Join-Path $RepoRoot "native_build.py"
$PrevPy = $env:PYO3_PYTHON
$PrevVenv = $env:VIRTUAL_ENV
Push-Location $RepoRoot
try {
    $env:PYO3_PYTHON = $Python
    $env:VIRTUAL_ENV = $Venv
    $Site = Join-Path $Venv "Lib\site-packages"
    $Files = @(Get-ChildItem -LiteralPath $Site -Filter "gw_core*.pyd" -File)
    $Pkg = Join-Path $Site "gw_core"
    if (Test-Path -LiteralPath $Pkg) {
        $Files += @(Get-ChildItem -LiteralPath $Pkg -Filter "*.pyd" -File)
    }
    foreach ($File in $Files) {
        try {
            # Request write access without truncation. Windows denies a mapped image.
            $Stream = [IO.File]::Open($File.FullName, "Open", "ReadWrite", "None")
            $Stream.Dispose()
        } catch {
            $Owners = @()
            foreach ($Proc in @(Get-Process -Name python,pythonw -ErrorAction SilentlyContinue)) {
                try {
                    if ($Proc.Modules.FileName -contains $File.FullName) {
                        $Owners += $Proc.Id
                    }
                } catch {
                    # Ignore elevated or exiting processes whose modules cannot be inspected.
                }
            }
            if ($Owners.Count -eq 0) { $Owners = @("unknown") }
            throw "gw_core locked or not writable, PID=$($Owners -join ','): $($File.FullName). Stop the owner manually."
        }
    }

    & $Python -I -B -c "import sys; sys.exit(0 if sys.implementation.name == 'cpython' and sys.version_info[:2] == (3,12) else 1)"
    if ($LASTEXITCODE -ne 0) { throw "Requires project .venv CPython 3.12" }

    & $Maturin develop --release --locked -m gw_core/Cargo.toml
    if ($LASTEXITCODE -ne 0) { throw "maturin failed: $LASTEXITCODE" }
    & $Python -I -B $Validator --check
    if ($LASTEXITCODE -ne 0) { throw "gw_core artifact rejected: $LASTEXITCODE" }
} finally {
    $env:PYO3_PYTHON = $PrevPy
    $env:VIRTUAL_ENV = $PrevVenv
    Pop-Location
}
