# Windows PowerShell 5.1。发行包已构建原生 wheel，用户无需安装 cargo 或 maturin。
[CmdletBinding()]
param(
    [Alias('project-dir')][string]$ProjectDir,
    [switch]$SkipFunnel,
    [switch]$AutoStart,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:LOCALAPPDATA 'GeminiGateway'
$app = Join-Path $base 'app'
$state = Join-Path $base 'state'
$manifest = "$state\installation.json"
$log = "$state\install.log"
$utf8 = New-Object Text.UTF8Encoding($false)

function Write-Stage([string]$Message) {
    Write-Host $Message
    $logDir = [IO.Path]::GetDirectoryName($log)
    # 早期校验失败时 $state 可能尚未建立或为非法链接，降级仅写控制台以避免掩盖原始错误。
    if ($logDir -and (Test-Path -LiteralPath $logDir -PathType Container)) {
        try {
            Assert-PlainDirectory $logDir
            if (Test-Path -LiteralPath $log) { Assert-PlainDirectory $log }
            [IO.File]::AppendAllText($log, "$(Get-Date -Format s) $Message" + [Environment]::NewLine, $utf8)
        } catch {
            # 日志写入失败不得覆盖原始业务异常。
        }
    }
}

function Assert-PlainDirectory([string]$Path) {
    if (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "拒绝操作链接或重解析点：$Path"
    }
}

function Initialize-State {
    if (-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess -or
        $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw '仅支持 Windows x64，请使用 64 位 PowerShell' }
    if ($Uninstall -and -not (Test-Path -LiteralPath $manifest)) { throw '无本安装记录' }
    [void][IO.Directory]::CreateDirectory($base)
    Assert-PlainDirectory $base
    [void][IO.Directory]::CreateDirectory($state)
    Assert-PlainDirectory $state
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($sid)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    [IO.Directory]::SetAccessControl($state, $acl)
    foreach ($entry in Get-ChildItem -LiteralPath $state -Force) { Assert-PlainDirectory $entry.FullName }
}

function Set-DownloadProxy {
    $inet = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if (-not $inet.ProxyEnable -or -not $inet.ProxyServer) { return }
    foreach ($entry in $inet.ProxyServer.Split(';')) {
        $pair = $entry.Trim() -split '=',2
        $endpoint = $pair[-1]
        if (-not $endpoint) { continue }
        if ($endpoint -notmatch '^\w+://') { $endpoint = "http://$endpoint" }
        foreach ($scheme in 'HTTP','HTTPS') {
            if ($pair.Count -eq 2 -and $pair[0] -ne $scheme) { continue }
            $key = $scheme + '_PROXY'
            if (-not [Environment]::GetEnvironmentVariable($key)) {
                [Environment]::SetEnvironmentVariable($key, $endpoint, 'Process')
            }
        }
    }
}

function Test-Package {
    if (-not (Test-Path -LiteralPath "$env:SystemRoot\System32\VCRUNTIME140.dll")) {
        throw '缺少 VCRUNTIME140.dll，请安装 Microsoft Visual C++ 2015–2022 x64 运行库'
    }
    if ($PSScriptRoot -match '\\OneDrive[^\\]*(\\|$)') { Write-Stage '提示：请确保 OneDrive 已完整下载发行包' }
    if ($PSScriptRoot.StartsWith($base + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $base.StartsWith($PSScriptRoot + '\', [StringComparison]::OrdinalIgnoreCase) -or $base -eq $PSScriptRoot) {
        throw '请从安装目录以外的独立解压目录运行 Install.cmd'
    }
    foreach ($name in 'git.exe','rg.exe') {
        if (-not (Get-Command $name -ErrorAction SilentlyContinue)) { Write-Stage "可选工具 $name 缺失，相关操作将受限" }
    }
    if (-not (& "$PSScriptRoot\scripts\find_tailscale.ps1")) { Write-Stage '未找到 Tailscale，可先在本机使用' }
}

function Copy-Package([string]$Source, [string]$Destination) {
    Assert-PlainDirectory $Source
    [void][IO.Directory]::CreateDirectory($Destination)
    foreach ($entry in Get-ChildItem -LiteralPath $Source -Force) {
        if ($entry.Name -in @('.git','.venv','__pycache__','.env','config.local.json','projects.json',
                              'data','data-gpt','runtime','state','backups','target')) { continue }
        if ($entry.Name -like '*.pyd') { continue }
        Assert-PlainDirectory $entry.FullName
        $target = Join-Path $Destination $entry.Name
        if ($entry.FullName.Length -ge 260 -or $target.Length -ge 260) { throw '文件路径过长，请缩短解压路径（必须小于 260 字符）' }
        if ($entry.PSIsContainer) { Copy-Package $entry.FullName $target }
        else {
            # 通过 FileStream 直接复制内容，天然剥离 MotW 且不依赖 Microsoft.PowerShell.Utility 模块。
            $inStream = [IO.File]::OpenRead($entry.FullName)
            try {
                $outStream = [IO.File]::Create($target)
                try { $inStream.CopyTo($outStream) } finally { $outStream.Dispose() }
            } finally { $inStream.Dispose() }
        }
    }
}

function Invoke-Uv([string[]]$Arguments) {
    # 避免将下载地址、镜像或代理凭证记入日志。
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $result = & $uv @Arguments --quiet 2>&1
        $success = $?
    } finally { $ErrorActionPreference = $previous }
    if (-not $success -or $LASTEXITCODE -ne 0) { throw "uv $($Arguments[0]) 失败，请检查发行包、网络或 UV_PYTHON_INSTALL_MIRROR" }
}

function Get-FileSha256Hex([string]$Path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $stream = [IO.File]::OpenRead($Path)
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
        } finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}

function Move-DirectoryWithRetry([string]$Source, [string]$Destination) {
    for ($attempt = 1; $attempt -le 6; $attempt++) {
        try {
            [IO.Directory]::Move($Source, $Destination)
            return
        } catch {
            if ($attempt -eq 6) { throw }
            Start-Sleep -Milliseconds 300
        }
    }
}

function New-Runtime([string]$Stage) {
    $uv = @("$Stage\uv.exe","$Stage\tools\uv.exe","$Stage\bin\uv.exe") |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $uv -or -not (Test-Path -LiteralPath "$uv.sha256")) { throw '发行包缺少 uv.exe 或 uv.exe.sha256' }
    $expected = (([IO.File]::ReadAllText("$uv.sha256").Trim() -split '\s+')[0]).ToLowerInvariant()
    if ($expected -notmatch '^[0-9a-f]{64}$' -or (Get-FileSha256Hex $uv) -ne $expected) {
        throw 'uv.exe SHA256 校验失败'
    }
    $wheelhouse = "$Stage\wheelhouse"
    $lock = "$Stage\requirements-win-amd64.lock.txt"
    if (-not (Test-Path -LiteralPath $lock) -or -not (Test-Path -LiteralPath $wheelhouse) -or
        -not (Get-ChildItem -LiteralPath $wheelhouse -Filter 'gw_core-*-win_amd64.whl') -or
        [IO.File]::ReadAllText($lock) -notmatch '(?im)^gw[-_]core\s*==') {
        throw '需要含 gw_core 的 requirements-win-amd64.lock.txt 及完整 wheelhouse'
    }
    $env:PYTHONUTF8 = '1'
    $env:UV_MANAGED_PYTHON = '1'
    $env:UV_NO_CONFIG = '1'
    $env:UV_NO_PROGRESS = '1'
    $python = "$Stage\.venv\Scripts\python.exe"
    $site = "$Stage\.venv\Lib\site-packages"
    # 旧环境随旧 app 整体归档，避免原地修补错误 ABI 的虚拟环境。
    Write-Stage '正在准备托管 CPython 3.12 和独立 .venv'
    Invoke-Uv @('python','install','3.12','--no-bin')
    Invoke-Uv @('venv',"$Stage\.venv",'--managed-python','--python','3.12','--relocatable')
    foreach ($dir in @($site,"$site\gw_core")) {
        if (Test-Path -LiteralPath $dir) {
            Get-ChildItem -LiteralPath $dir -Filter 'gw_core*.pyd' -File | Remove-Item -Force
        }
    }
    Invoke-Uv @('pip','sync','--python',$python,'--require-hashes','--offline','--no-index','--no-cache',
                '--only-binary',':all:','--find-links',$wheelhouse,$lock)
    & $python -B "$Stage\native_build.py" --check
    if ($LASTEXITCODE) { throw 'gw_core 原生构建校验失败' }
    $helpText = (& $python -B "$Stage\main_v3.py" --help | Out-String)
    if ($LASTEXITCODE) { throw '发行包网关参数检查失败' }
    foreach ($flag in '--admin-port','--projects-file','--bootstrap-ticket-file','--data-dir-b') {
        if (-not $helpText.Contains($flag)) { throw "发行包缺少网关必需参数 $flag，请使用完整版本" }
    }
}

function Invoke-Lifecycle([string]$Root, [string]$Operation, [string]$Archive, [string]$StartState) {
    $arguments = @("$Root\scripts\upgrade_state_backup.py",$Operation)
    if ($Archive) { $arguments += $Archive }
    if ($StartState) { $arguments += @('--start-state',$StartState) }
    & "$Root\.venv\Scripts\python.exe" -B @arguments | Out-Host
    if ($Operation -eq 'restore') { return $LASTEXITCODE }
    if ($LASTEXITCODE) { throw "生命周期操作失败：$Operation" }
}

function Set-UninstallEntry([string]$Id, [bool]$Remove) {
    $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\GeminiGateway-$Id"
    $command = '"' + "$app\Uninstall.cmd" + '"'
    $receipt = "$state\registry.json"
    if (Test-Path -LiteralPath $key) {
        if (-not (Test-Path -LiteralPath $receipt)) { Write-Warning '保留未登记的注册项'; return }
        $actual = Get-ItemProperty -LiteralPath $key
        if ($actual.InstallLocation -cne $app -or $actual.UninstallString -cne $command -or
            $actual.DisplayName -cne 'Gemini Gateway' -or (Get-Item -LiteralPath $key).ValueCount -ne 3 -or
            (Get-Item -LiteralPath $key).SubKeyCount -ne 0 -or
            (Get-Content -LiteralPath $receipt -Raw -Encoding UTF8 | ConvertFrom-Json).id -cne $Id) {
            Write-Warning '注册项已改变，保留现状'
            return
        }
        if ($Remove) {
            Remove-Item -LiteralPath $key
            [IO.File]::Delete($receipt)
        }
        return
    }
    if ($Remove) { return }
    [void](New-Item -Path $key)
    Set-ItemProperty -LiteralPath $key -Name DisplayName -Value 'Gemini Gateway'
    Set-ItemProperty -LiteralPath $key -Name InstallLocation -Value $app
    Set-ItemProperty -LiteralPath $key -Name UninstallString -Value $command
    [IO.File]::WriteAllText($receipt, (@{id=$Id} | ConvertTo-Json), $utf8)
}

function Remove-Installation([string]$Id) {
    Write-Stage '正在检查双通道是否空闲并关闭本实例'
    Invoke-Lifecycle $app 'uninstall'
    if (Test-Path -LiteralPath "$state\task.sha256") { & "$app\autostart.ps1" -Uninstall }
    Set-UninstallEntry $Id $true
    # PS 5.1 的递归删除遇到目录联接可能越界，因此先逐层检查。
    Assert-Tree $app
    Remove-Item -LiteralPath $app -Recurse -Force
    [IO.File]::Delete($manifest)
    Write-Stage '程序已卸载，默认保留项目、凭据和升级备份'
}

function Assert-Tree([string]$Path) {
    Assert-PlainDirectory $Path
    foreach ($entry in Get-ChildItem -LiteralPath $Path -Force) {
        Assert-PlainDirectory $entry.FullName
        if ($entry.PSIsContainer) { Assert-Tree $entry.FullName }
    }
}

function Resolve-InstallProject([string]$Root) {
    # 通过 UTF-8 JSON 文件与 Python 交换中文路径和错误文案，避开 PS 5.1 控制台代码页乱码。
    $resultFile = "$Root\.project-selection.json"
    if (Test-Path -LiteralPath $resultFile) { [IO.File]::Delete($resultFile) }
    $arguments = @("$Root\scripts\upgrade_state_backup.py",'select-project','--interactive','--output',$resultFile)
    if ($ProjectDir) { $arguments += @('--project-dir',$ProjectDir) }
    $previous = $ErrorActionPreference
    try {
        # 避免 Python 输出到 stderr 时在重定向或严格错误策略下提前中断，确保始终读取 JSON 结果并清理临时文件。
        $ErrorActionPreference = 'Continue'
        & "$Root\.venv\Scripts\python.exe" -B @arguments | Out-Host
        $exitCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
    $payload = $null
    if (Test-Path -LiteralPath $resultFile -PathType Leaf) {
        try {
            $payload = Get-Content -LiteralPath $resultFile -Raw -Encoding UTF8 | ConvertFrom-Json
        } finally {
            [IO.File]::Delete($resultFile)
        }
    }
    if ($exitCode -ne 0) {
        if ($payload -and $payload.error) { throw [string]$payload.error }
        throw '未选择有效项目目录，已取消安装'
    }
    if (-not $payload -or -not $payload.ok -or -not $payload.project_dir) {
        throw '项目目录校验未返回有效路径'
    }
    return [pscustomobject]@{
        ProjectDir = [string]$payload.project_dir
        Source     = if ($payload.source) { [string]$payload.source } else { '' }
    }
}

function Start-Installed([string[]]$Options) {
    & "$app\.venv\Scripts\python.exe" -B "$app\autostart_launcher.py" @Options
    if ($LASTEXITCODE) { throw '启动校验失败' }
}

function Install-Package([string]$Id) {
    Test-Package
    $stamp = [Guid]::NewGuid().ToString('N')
    $stage = "$base\stage-$stamp"
    if (Test-Path -LiteralPath $stage) { throw '暂存路径已被占用' }
    try {
        Install-Stage $stage $stamp $Id
    } finally {
        if (Test-Path -LiteralPath $stage) {
            Assert-Tree $stage
            $resolved = (Resolve-Path -LiteralPath $stage).ProviderPath
            if ($resolved -ne (Join-Path $base "stage-$stamp")) { throw '暂存目录路径异常' }
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}

function Install-Stage([string]$Stage, [string]$Stamp, [string]$Id) {
    $archive = "$state\backups\$stamp"
    Write-Stage '正在暂存新版本并解除文件下载标记'
    Copy-Package $PSScriptRoot $stage
    [IO.File]::WriteAllText("$stage\.install-id", $Id, $utf8)
    $http = $env:HTTP_PROXY
    $https = $env:HTTPS_PROXY
    try {
        Set-DownloadProxy
        New-Runtime $stage
    } finally {
        $env:HTTP_PROXY = $http
        $env:HTTPS_PROXY = $https
    }
    # 在停机、换版、写 installation.json 与标记 unconfirmed 之前先完成目录选择与校验，
    # 确保用户取消或传入无效目录时不会留下半安装状态，也不中断既有运行实例。
    Write-Stage '正在确认项目目录'
    $selectedProject = Resolve-InstallProject $stage
    [void][IO.Directory]::CreateDirectory($archive)
    $activated = $false
    $oldMoved = $false
    $startState = 'not-attempted'
    try {
        Write-Stage '正在确认空闲、优雅停机并备份 SQLite 和项目状态'
        Invoke-Lifecycle $stage 'prepare' $archive
        if (Test-Path -LiteralPath $app) {
            Move-DirectoryWithRetry $app "$archive\app"
            $oldMoved = $true
        }
        Move-DirectoryWithRetry $stage $app
        $activated = $true
        [IO.File]::WriteAllText($manifest, (@{id=$Id; app=$app} | ConvertTo-Json), $utf8)
        $options = @('--interactive','--installing','--project-dir',$selectedProject.ProjectDir)
        if ($selectedProject.Source) { $options += @('--project-source',$selectedProject.Source) }
        if ($SkipFunnel) { $options += '--skip-funnel' }
        $startState = 'unconfirmed'
        Start-Installed $options
        $startState = 'accepted'
        Invoke-Lifecycle $app 'verify'
    } catch {
        $failure = $_
        $failureMessage = if ($failure.Exception) { $failure.Exception.Message } else { [string]$failure }
        Write-Stage '安装未通过，正在检查并恢复旧版本'
        # 将回滚与恢复旧服务逻辑整体包入内层 try/catch，避免回滚异常吞掉原始安装失败原因。
        try {
            # 激活前没有新进程，无须用可能不完整的快照覆盖原状态。
            $restoredOk = -not $activated
            if ($activated) {
                try {
                    $restoreExit = Invoke-Lifecycle $app 'restore' $archive $startState
                    # 只有 0 或 RESTORE_FAILED (43) 证明已完成停机；未知退出码也必须保留原位。
                    if ($restoreExit -isnot [int] -or $restoreExit -notin 0,43) { throw "restore 退出码：$restoreExit" }
                } catch {
                    throw "未确认新实例退出并释放双端口，已中止回滚，未移动程序或重启。请人工核对 $app 和备份 $archive ：$($_.Exception.Message)"
                }
                $restoredOk = $restoreExit -eq 0
                if (-not $restoredOk) {
                    Write-Stage "新实例已停机但状态恢复失败，仅回切程序目录，禁止自动重启。请人工核对快照和失败副本 $archive"
                }
                if (Test-Path -LiteralPath $app) { Move-DirectoryWithRetry $app "$archive\failed-app" }
                if (-not $oldMoved -and -not $restoredOk -and (Test-Path -LiteralPath $manifest -PathType Leaf)) {
                    # 全新安装且状态回滚失败时归档残留 installation.json，防止下次重装因目录不一致被卡死。
                    Move-Item -LiteralPath $manifest -Destination "$archive\failed-installation.json" -Force
                }
            }
            if ($oldMoved) { Move-DirectoryWithRetry "$archive\app" $app }
            if (($oldMoved -or -not $activated) -and $restoredOk -and (Test-Path -LiteralPath "$archive\running.json" -PathType Leaf) -and (Test-Path -LiteralPath $app)) {
                $origin = (Get-Content -LiteralPath "$archive\running.json" -Raw -Encoding UTF8 | ConvertFrom-Json).origin
                Start-Installed @('--installing','--recover-origin',$origin)
                Invoke-Lifecycle $app 'verify'
                Write-Stage '原实例已恢复并通过双通道健康检查'
            }
        } catch {
            $rollbackError = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
            throw "原始安装失败：$failureMessage；回滚阶段另发生异常：$rollbackError"
        }
        throw $failure
    }
    try {
        Set-UninstallEntry $Id $false
        if ($AutoStart) { & "$app\autostart.ps1" }
    } catch { Write-Stage '可选卸载注册或登录任务未能写入，仍可使用 Uninstall.cmd 和 launch-v3.ps1' }
    Write-Stage '安装完成。双通道健康检查通过。'
}

function Invoke-Setup {
    $guard = $null
    $purge = $false
    try {
        # 将 Initialize-State 纳入外层 try，保证架构或卸载前校验失败统一走 Write-Stage 安全降级输出。
        Initialize-State
        $guard = [IO.File]::Open("$state\install.lock", 'OpenOrCreate', 'ReadWrite', 'None')
        $id = [Guid]::NewGuid().ToString('N')
        if (Test-Path -LiteralPath $app) {
            Assert-PlainDirectory $app
            $receipt = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
            $id = $receipt.id
            if ($id -cnotmatch '^[a-f0-9]{32}$' -or $receipt.app -ne $app -or
                [IO.File]::ReadAllText("$app\.install-id") -cne $id) { throw '安装归属不匹配，拒绝操作' }
        } elseif ($Uninstall -or (Test-Path -LiteralPath $manifest)) { throw '安装记录与程序目录不一致' }
        if ($Uninstall) {
            Remove-Installation $id
            $purge = (Read-Host '永久清理 state（包括凭据、数据和备份）？输入 DELETE 确认，回车保留') -ceq 'DELETE'
        } else { Install-Package $id }
    } catch {
        Write-Stage "操作失败：$($_.Exception.Message)"
        exit 1
    } finally {
        if ($guard) { $guard.Dispose() }
    }
    if ($purge) {
        Assert-Tree $state
        Remove-Item -LiteralPath $state -Recurse -Force
    }
}

Invoke-Setup
