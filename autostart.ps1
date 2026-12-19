# 任务名与安装 ID 绑定，卸载时再比对实际任务定义。
[CmdletBinding()]
param([switch]$Uninstall, [switch]$Status, [switch]$Run)
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:LOCALAPPDATA 'GeminiGateway'
$app = Join-Path $base 'app'
$state = Join-Path $base 'state'
$id = (Get-Content -LiteralPath "$state\installation.json" -Raw -Encoding UTF8 | ConvertFrom-Json).id
if ($id -cnotmatch '^[a-f0-9]{32}$' -or [IO.File]::ReadAllText("$app\.install-id") -cne $id) {
    throw '无法确认安装归属'
}
$name = "GeminiGateway-$id"
$receipt = "$state\task.sha256"
$pythonw = "$app\.venv\Scripts\pythonw.exe"
$arguments = '"' + "$app\autostart_launcher.py" + '"'
if ($Run) {
    Start-Process -FilePath $pythonw -ArgumentList $arguments -WorkingDirectory $app -WindowStyle Hidden
    return
}
function Get-TaskDigest {
    $xml = Export-ScheduledTask -TaskPath '\' -TaskName $name
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToBase64String($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($xml))) }
    finally { $hash.Dispose() }
}
$existing = Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction SilentlyContinue
if ($Status) { $existing; return }
if ($existing) {
    if (-not (Test-Path -LiteralPath $receipt) -or (Get-TaskDigest) -cne [IO.File]::ReadAllText($receipt)) {
        Write-Warning '计划任务已被修改或无安装记录，保持原样'
        return
    }
    if ($Uninstall) {
        Unregister-ScheduledTask -TaskPath '\' -TaskName $name -Confirm:$false
        [IO.File]::Delete($receipt)
    }
    return
}
if ($Uninstall) { return }
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $pythonw -Argument $arguments -WorkingDirectory $app
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskPath '\' -TaskName $name -Action $action -Trigger $trigger `
    -Settings $settings -Principal $principal | Out-Null
[IO.File]::WriteAllText($receipt, (Get-TaskDigest))
