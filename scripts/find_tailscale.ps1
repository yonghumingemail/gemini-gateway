# 与 public_url.tailscale_exe 保持相同顺序，不运行 CLI。
foreach ($dir in @($env:ProgramW6432, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
    if ($dir) {
        $path = Join-Path $dir "Tailscale\tailscale.exe"
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
}
$cmd = Get-Command tailscale.exe -CommandType Application -ErrorAction SilentlyContinue
if ($cmd) { return $cmd.Source }
