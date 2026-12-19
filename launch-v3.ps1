[CmdletBinding()]
param(
    [Alias('project-dir')][string]$ProjectDir,
    [switch]$SkipFunnel
)
$ErrorActionPreference = "Stop"
$app = Join-Path $env:LOCALAPPDATA 'GeminiGateway\app'
$python = Join-Path $app '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw "请先运行 Install.cmd" }
$options = @('--interactive')
if ($ProjectDir) { $options += @('--project-dir', $ProjectDir) }
if ($SkipFunnel) { $options += '--skip-funnel' }
& $python -B (Join-Path $app 'autostart_launcher.py') @options
exit $LASTEXITCODE
