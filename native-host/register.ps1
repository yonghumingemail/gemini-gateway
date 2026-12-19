<#
.SYNOPSIS
    注册 Gemini Gateway 的 Native Messaging Host(Chrome / Edge)。
    只写 HKCU,不需要管理员权限。

.PARAMETER ExtensionId
    Chrome 扩展的真实 ID,用于替换 manifest 文件里的占位符。

.EXAMPLE
    .\register.ps1 -ExtensionId abcdefghijklmnopabcdefghijklmnop
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ExtensionId
)

$ErrorActionPreference = "Stop"

$ExtensionId = $ExtensionId.Trim().ToLowerInvariant()
if ($ExtensionId -notmatch '^[a-p]{32}$') {
    Write-Error ("非法的 Chrome 扩展 ID: '" + $ExtensionId + "'（必须为 32 位小写字母 a-p）")
    exit 1
}

# $PSScriptRoot 在部分调用方式下为空（实测：powershell -File 传相对路径时会为空），
# 此时 Join-Path 会以「无法将参数绑定到参数 Path，因为该参数是空值」直接失败。
# 用 $MyInvocation.MyCommand.Path 兜底，两条都拿不到才退出。
$ScriptDir = $PSScriptRoot
if ([string]::IsNullOrEmpty($ScriptDir)) {
    $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
if ([string]::IsNullOrEmpty($ScriptDir)) {
    Write-Error "无法确定脚本所在目录，请用绝对路径调用本脚本"
    exit 1
}

# 所有路径都从脚本自身所在目录推导,不写死盘符/用户名,
# 换一台机器、换一个用户名都能直接用。
$HostName = "com.gemini_gateway.host"
$ManifestPath = Join-Path $ScriptDir "${HostName}.json"
$ExampleManifestPath = Join-Path $ScriptDir "$HostName.json.example"
$HostExePath = Join-Path $ScriptDir "gw_host.exe"

$FirstRegistration = -not (Test-Path -LiteralPath $ManifestPath)
$ManifestSource = if ($FirstRegistration) { $ExampleManifestPath } else { $ManifestPath }

if (-not (Test-Path $HostExePath)) {
    Write-Warning ("未找到 " + $HostExePath + "，请先运行 .\rebuild.ps1 打包 gw_host.exe（否则浏览器面板无法拉起网关）。")
}

# --- 第一步: 自动写入当前机器的 gw_host.exe 路径与扩展 ID（幂等、UTF-8 无 BOM） ---
$manifestMap = [ordered]@{}
try {
    $rawManifest = Get-Content -LiteralPath $ManifestSource -Raw -Encoding UTF8
    $parsedManifest = $rawManifest | ConvertFrom-Json
    if ($null -eq $parsedManifest -or $parsedManifest -is [System.Array] -or $parsedManifest -is [string] -or $parsedManifest -is [ValueType]) {
        throw "根节点不是 JSON 对象"
    }
    foreach ($prop in $parsedManifest.PSObject.Properties) {
        $manifestMap[$prop.Name] = $prop.Value
    }
} catch {
    Write-Error ("读取或解析 Native Host manifest 失败，已中止以免损坏文件: " + $ManifestSource + " (" + $_.Exception.Message + ")")
    exit 1
}
$manifestMap["name"] = $HostName
$manifestMap["path"] = $HostExePath
# 授权名单只从当前安装的原始清单提取；更新名称和路径不得替不匹配的清单补发授权。
function Test-LocalManifestFile($File) {
    return $File -is [System.IO.FileInfo] -and
        -not ($File.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Test-MatchingNativeManifest($Manifest, [string]$ExpectedName) {
    return $Manifest -is [pscustomobject] -and $Manifest.name -is [string] -and
        $Manifest.name -ceq $ExpectedName -and $Manifest.type -is [string] -and
        $Manifest.type -ceq 'stdio' -and $Manifest.path -is [string] -and
        [StringComparer]::OrdinalIgnoreCase.Equals($Manifest.path, $HostExePath) -and
        $Manifest.allowed_origins -is [array]
}

function Get-AllowedExtensionOrigins($Candidates) {
    $validOrigins = New-Object System.Collections.Generic.List[string]
    foreach ($item in $Candidates) {
        if ($item -isnot [string]) {
            continue
        }
        $cleanOrigin = $item.Trim().ToLowerInvariant()
        if ([string]::IsNullOrEmpty($cleanOrigin) -or $cleanOrigin -match 'replace_with_extension_id') {
            continue
        }
        if ($cleanOrigin.StartsWith("chrome-extension://") -and -not $cleanOrigin.EndsWith("/")) {
            $cleanOrigin = $cleanOrigin + "/"
        }
        if ($cleanOrigin -notmatch '^chrome-extension://[a-p]{32}/$') {
            Write-Warning "已丢弃非法 allowed_origins 项（必须匹配 ^chrome-extension://[a-p]{32}/$）"
            continue
        }
        if (-not $validOrigins.Contains($cleanOrigin)) {
            $validOrigins.Add($cleanOrigin)
        }
    }
    return $validOrigins.ToArray()
}

$fallbackOrigins = @()
$currentOrigins = @()
if ($FirstRegistration) {
    $currentOrigins = @(Get-AllowedExtensionOrigins $manifestMap["allowed_origins"])
    $LegacyHostName = "com.qingmu.gemini_gateway"
    $LegacyManifestPath = Join-Path $ScriptDir "${LegacyHostName}.json"
    try {
        $legacyFile = Get-Item -LiteralPath $LegacyManifestPath -ErrorAction SilentlyContinue
        if (Test-LocalManifestFile $legacyFile) {
            $legacy = Get-Content -LiteralPath $LegacyManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
            if (Test-MatchingNativeManifest $legacy $LegacyHostName) {
                $fallbackOrigins = @(Get-AllowedExtensionOrigins $legacy.allowed_origins)
            }
        }
    } catch {
        Write-Warning "无法读取旧 Native Host 清单，未迁移旧扩展授权。"
    }
} else {
    # 注册或配置写入中断后，下一次从已生成的同安装新清单续接，不重新导入旧清单。
    $currentFile = Get-Item -LiteralPath $ManifestPath -ErrorAction SilentlyContinue
    if ((Test-LocalManifestFile $currentFile) -and (Test-MatchingNativeManifest $parsedManifest $HostName)) {
        $currentOrigins = @(Get-AllowedExtensionOrigins $parsedManifest.allowed_origins)
        $fallbackOrigins = $currentOrigins
    }
}

$origins = New-Object System.Collections.Generic.List[string]
foreach ($origin in ($currentOrigins + $fallbackOrigins)) {
    if (-not $origins.Contains($origin)) {
        $origins.Add($origin)
    }
}
$targetOrigin = ("chrome-extension://" + $ExtensionId + "/").ToLowerInvariant()
if (-not $origins.Contains($targetOrigin)) {
    $origins.Add($targetOrigin)
}
# 用 @($origins.ToArray()) 强制保持 JSON 数组，防止单元素被 ConvertTo-Json 序列化为字符串
$manifestMap["allowed_origins"] = @($origins.ToArray())
$newContent = ($manifestMap | ConvertTo-Json -Depth 4) + "`n"
[System.IO.File]::WriteAllText($ManifestPath, $newContent, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ("已更新 manifest: path=" + $HostExePath + ", extension_id=" + $ExtensionId)

# --- 第二步: 写注册表,告诉浏览器去哪找这个 manifest ---
# 默认值(REG_SZ)必须是 manifest 文件的绝对路径。
# 用 reg.exe 写默认值,比 Set-ItemProperty 操作 "(default)" 更可靠。
function Register-NativeHost {
    param(
        [string]$RegistryRootPs,   # PowerShell 风格路径,如 HKCU:\Software\...
        [string]$BrowserLabel
    )
    try {
        $keyPath = Join-Path $RegistryRootPs $HostName
        if (-not (Test-Path $keyPath)) {
            New-Item -Path $keyPath -Force | Out-Null
        }

        # 转成 reg.exe 认识的路径格式(去掉 PSDrive 的冒号)
        $regPath = $keyPath -replace "^HKCU:\\", "HKCU\"
        reg.exe add $regPath /ve /t REG_SZ /d $ManifestPath /f | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning ("写入 " + $BrowserLabel + " 注册表失败 (reg.exe 退出码: " + $LASTEXITCODE + "): " + $regPath)
            return $false
        }

        Write-Host ("已写入 " + $BrowserLabel + " 注册表: " + $regPath)
        return $true
    } catch {
        Write-Warning ("写入 " + $BrowserLabel + " 注册表失败: " + $_)
        return $false
    }
}

$chromeRoot = "HKCU:\Software\Google\Chrome\NativeMessagingHosts"
$edgeRoot = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts"

$chromeOk = Register-NativeHost -RegistryRootPs $chromeRoot -BrowserLabel "Chrome"

# Edge 分支失败不影响主流程(用户可能根本没装 Edge,或者不关心它)
try {
    Register-NativeHost -RegistryRootPs $edgeRoot -BrowserLabel "Edge" | Out-Null
} catch {
    Write-Warning ("Edge 注册表写入过程中出现问题,已忽略: " + $_)
}

if (-not $chromeOk) {
    Write-Error "Chrome 注册表写入失败,注册未完成"
    exit 1
}

# --- 第三步: 将本次 ExtensionId 幂等回填到网关根 config.local.json 的 allowed_extension_ids ---
$GatewayRoot = Split-Path -Parent $ScriptDir
$LocalConfigPath = Join-Path $GatewayRoot "config.local.json"
$NormalizedExtId = $ExtensionId

if (-not [string]::IsNullOrEmpty($NormalizedExtId)) {
    $cfgMap = [ordered]@{}
    $canWriteLocalConfig = $true

    if (Test-Path $LocalConfigPath) {
        try {
            $rawLocalCfg = Get-Content -Path $LocalConfigPath -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($rawLocalCfg)) {
                $parsedCfg = $rawLocalCfg | ConvertFrom-Json
                if ($null -eq $parsedCfg -or $parsedCfg -is [System.Array] -or $parsedCfg -is [string] -or $parsedCfg -is [ValueType]) {
                    Write-Warning ("config.local.json 根节点不是 JSON 对象，已跳过回填 allowed_extension_ids 以免破坏原文件: " + $LocalConfigPath)
                    $canWriteLocalConfig = $false
                } else {
                    foreach ($prop in $parsedCfg.PSObject.Properties) {
                        $cfgMap[$prop.Name] = $prop.Value
                    }
                }
            }
        } catch {
            Write-Warning ("config.local.json 解析失败，已跳过回填 allowed_extension_ids 以免破坏原文件: " + $LocalConfigPath + " (" + $_.Exception.Message + ")")
            $canWriteLocalConfig = $false
        }
    }

    if ($canWriteLocalConfig) {
        $extIds = New-Object System.Collections.Generic.List[string]
        if ($cfgMap.Contains("allowed_extension_ids") -and $null -ne $cfgMap["allowed_extension_ids"]) {
            $existingIds = $cfgMap["allowed_extension_ids"]
            if ($existingIds -is [string]) {
                $existingIds = $existingIds -split ","
            }
            foreach ($item in $existingIds) {
                if ($null -ne $item) {
                    $cleanItem = ([string]$item).Trim().ToLowerInvariant()
                    if ([string]::IsNullOrEmpty($cleanItem)) {
                        continue
                    }
                    if ($cleanItem -notmatch '^[a-p]{32}$') {
                        Write-Warning ("已丢弃非法 allowed_extension_ids 项: '" + $cleanItem + "'（必须匹配 ^[a-p]{32}$）")
                        continue
                    }
                    if (-not $extIds.Contains($cleanItem)) {
                        $extIds.Add($cleanItem)
                    }
                }
            }
        }
        # 按网关的环境变量/配置优先顺序判断，这次迁移前是否会读取旧清单作为兜底。
        if ($fallbackOrigins.Count -gt 0) {
            $explicitIds = $cfgMap["allowed_extension_ids"]
            if (-not [string]::IsNullOrWhiteSpace($env:GATEWAY_ALLOWED_EXTENSION_IDS)) {
                $explicitIds = $env:GATEWAY_ALLOWED_EXTENSION_IDS
            }
            if ($explicitIds -is [string]) {
                $explicitIds = $explicitIds -split ","
            }
            $hasExplicitIds = $explicitIds -is [array] -and @(
                $explicitIds | Where-Object { $_ -is [string] -and -not [string]::IsNullOrWhiteSpace($_) }
            ).Count -gt 0
            if (-not $hasExplicitIds) {
                foreach ($origin in $fallbackOrigins) {
                    $id = $origin.Substring("chrome-extension://".Length, 32)
                    if (-not $extIds.Contains($id)) {
                        $extIds.Add($id)
                    }
                }
            }
        }
        if (-not $extIds.Contains($NormalizedExtId)) {
            $extIds.Add($NormalizedExtId)
        }
        $cfgMap["allowed_extension_ids"] = @($extIds.ToArray())

        $localCfgJson = ($cfgMap | ConvertTo-Json -Depth 10) + "`n"
        $tmpLocalCfg = $LocalConfigPath + "." + $PID + ".tmp"
        [System.IO.File]::WriteAllText($tmpLocalCfg, $localCfgJson, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -Path $tmpLocalCfg -Destination $LocalConfigPath -Force
        Write-Host ("已更新 config.local.json 的 allowed_extension_ids: " + $LocalConfigPath + " (+" + $NormalizedExtId + ")")
    }
}

Write-Host ""
Write-Host "注册完成。可用以下命令验证:"
Write-Host '    reg query "HKCU\Software\Google\Chrome\NativeMessagingHosts\com.gemini_gateway.host"'
