#Requires -Version 7.0
<#
.SYNOPSIS
    在 Windows 上原生构建 LACTSSL-Lite 发布二进制。

.DESCRIPTION
    与 Makefile 的 build/windows 目标保持一致：
      1. 构建前端静态资源（web/dist）
      2. 复制到 internal/webui/dist 并生成 .gz 预压缩文件
      3. 压缩 internal/i18n/locales 到 internal/i18n/dist
      4. 使用 CGO + embed 标签编译 Windows 二进制

    产物写入 dist/：
      dist/lactssl.exe                     （amd64，其它架构为 lactssl-<arch>.exe）
      dist/lactssl.exe.sha256              （SHA256 校验和）
      dist/lactssl_<版本>_windows_<架构>.zip

.PARAMETER Version
    版本号。省略时按 BUILD_TIME 中的本地时间生成日期版本，形如 2026.12.04-101901。

.PARAMETER BuildTime
    本地构建时间，RFC3339 格式，带时区偏移（如 2026-12-04T10:10:44+08:00）或 Z。
    省略时取当前本地时间。

.PARAMETER Arch
    目标架构，默认 amd64。

.PARAMETER CC
    C 编译器。省略时 amd64 使用 gcc，arm64 使用 aarch64-w64-mingw32-gcc。

.PARAMETER SkipWeb
    跳过 npm ci / npm run build，复用现有的 web/dist。

.PARAMETER NoZip
    只生成二进制与校验和，不打包 zip。

.EXAMPLE
    pwsh -File scripts/build-windows.ps1

.EXAMPLE
    pwsh -File scripts/build-windows.ps1 -Version 1.2.3 -BuildTime 2026-12-04T10:10:44+08:00
#>
[CmdletBinding()]
param(
    [string]$Version,
    [string]$BuildTime,
    [ValidateSet('amd64', 'arm64')]
    [string]$Arch = 'amd64',
    [string]$CC,
    [switch]$SkipWeb,
    [switch]$NoZip
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Invariant = [System.Globalization.CultureInfo]::InvariantCulture

function Write-Step {
    param([Parameter(Mandatory)][string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Resolve-Command {
    param([Parameter(Mandatory)][string]$Name)
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd -or -not $cmd.Source) {
        throw "未找到 $Name，请先安装并加入 PATH。"
    }
    return $cmd.Source
}

function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [Parameter(Mandatory)][string]$WorkingDirectory
    )

    Push-Location -LiteralPath $WorkingDirectory
    try {
        & $FilePath @ArgumentList
        $exitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    if ($exitCode -ne 0) {
        throw "命令失败（退出码 $exitCode）：$FilePath $($ArgumentList -join ' ')"
    }
}

function Resolve-BuildTime {
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return [DateTimeOffset]::Now.ToString('yyyy-MM-ddTHH:mm:sszzz', $Invariant)
    }

    # 只接受带时区的 RFC3339 形式，避免版本号把本地时间误当成 UTC。
    if ($Value -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$') {
        throw "无效的 BuildTime：$Value（要求 YYYY-MM-DDTHH:MM:SSZ 或 YYYY-MM-DDTHH:MM:SS+08:00）"
    }
    $wallClock = [DateTime]::MinValue
    $ok = [DateTime]::TryParseExact(
        $Value.Substring(0, 19),
        'yyyy-MM-ddTHH:mm:ss',
        $Invariant,
        [System.Globalization.DateTimeStyles]::None,
        [ref]$wallClock
    )
    if (-not $ok) {
        throw "无效的 BuildTime：$Value（日期时间超出有效范围）"
    }
    $zone = $Value.Substring(19)
    if ($zone -ne 'Z') {
        $zoneHour = [int]$zone.Substring(1, 2)
        $zoneMinute = [int]$zone.Substring(4, 2)
        if ($zoneHour -gt 23 -or $zoneMinute -gt 59) {
            throw "无效的 BuildTime：$Value（时区偏移超出有效范围）"
        }
    }
    return $Value
}

function Format-DateVersion {
    param([Parameter(Mandatory)][datetime]$WallClock)
    return $WallClock.ToString('yyyy.MM.dd-HHmmss', $Invariant)
}

# 使用 .NET 流写入 gzip，避免依赖 Windows 上通常不存在的 gzip 命令。
function Compress-GzipFile {
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Destination
    )

    $input = [System.IO.File]::OpenRead($Source)
    try {
        $output = [System.IO.File]::Create($Destination)
        try {
            $gzip = [System.IO.Compression.GZipStream]::new(
                $output,
                [System.IO.Compression.CompressionLevel]::SmallestSize,
                $false
            )
            try {
                $input.CopyTo($gzip)
            }
            finally {
                $gzip.Dispose()
            }
        }
        finally {
            $output.Dispose()
        }
    }
    finally {
        $input.Dispose()
    }
}

# ---------------------------------------------------------------------------
# 路径与构建参数
# ---------------------------------------------------------------------------

$RepoRoot = Split-Path -Parent $PSScriptRoot
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

$WebDir     = Join-Path $RepoRoot 'web'
$WebDist    = Join-Path $WebDir 'dist'
$WebUIEmbed = Join-Path $RepoRoot 'internal/webui/dist'
$I18nLocales = Join-Path $RepoRoot 'internal/i18n/locales'
$I18nEmbed  = Join-Path $RepoRoot 'internal/i18n/dist'
$DistDir    = Join-Path $RepoRoot 'dist'

$BuildTime = Resolve-BuildTime $BuildTime
if ([string]::IsNullOrWhiteSpace($Version)) {
    # 版本号取 BUILD_TIME 里的本地墙上时间，不再换算成 UTC。
    $Version = Format-DateVersion ([DateTime]::ParseExact(
        $BuildTime.Substring(0, 19),
        'yyyy-MM-ddTHH:mm:ss',
        $Invariant,
        [System.Globalization.DateTimeStyles]::None
    ))
}
else {
    $Version = $Version.Trim()
}
if ([string]::IsNullOrWhiteSpace($Version)) {
    throw 'Version 不能为空。'
}

$BinName = if ($Arch -eq 'amd64') { 'lactssl.exe' } else { "lactssl-$Arch.exe" }
$BinPath = Join-Path $DistDir $BinName
$ZipPath = Join-Path $DistDir "lactssl_${Version}_windows_${Arch}.zip"

Write-Host 'LACTSSL-Lite Windows 构建'
Write-Host "  版本:     $Version"
Write-Host "  构建时间: $BuildTime"
Write-Host "  架构:     windows/$Arch"
Write-Host "  源码目录: $RepoRoot"
Write-Host ''

# ---------------------------------------------------------------------------
# 依赖检查
# ---------------------------------------------------------------------------

$GoExe = Resolve-Command 'go'

if ($CC) {
    $CCExe = Resolve-Command $CC
}
else {
    $candidates = if ($Arch -eq 'arm64') {
        @('aarch64-w64-mingw32-gcc')
    }
    else {
        @('gcc', 'x86_64-w64-mingw32-gcc')
    }

    $CCExe = $null
    foreach ($candidate in $candidates) {
        $found = Get-Command $candidate -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and $found.Source) {
            $CCExe = $found.Source
            break
        }
    }
    if (-not $CCExe) {
        throw "未找到 C 编译器（尝试过：$($candidates -join ', ')）。请安装 MinGW-w64，或通过 -CC 指定。"
    }
}

# ---------------------------------------------------------------------------
# 1. 前端
# ---------------------------------------------------------------------------

if ($SkipWeb) {
    if (-not (Test-Path -LiteralPath $WebDist)) {
        throw "已指定 -SkipWeb，但前端产物不存在：$WebDist"
    }
    Write-Step '跳过前端构建，复用 web/dist'
}
else {
    $NpmExe = Resolve-Command 'npm'

    $NpmStamp = Join-Path $WebDir 'node_modules/.package-lock.json'
    $needInstall = -not (Test-Path -LiteralPath $NpmStamp)
    if (-not $needInstall) {
        $stampTime = (Get-Item -LiteralPath $NpmStamp).LastWriteTimeUtc
        foreach ($name in @('package.json', 'package-lock.json')) {
            $file = Join-Path $WebDir $name
            if ((Get-Item -LiteralPath $file).LastWriteTimeUtc -gt $stampTime) {
                $needInstall = $true
                break
            }
        }
    }

    if ($needInstall) {
        Write-Step '安装前端依赖（npm ci）'
        Invoke-Native -FilePath $NpmExe -ArgumentList @('ci', '--no-audit', '--no-fund') -WorkingDirectory $WebDir
    }

    Write-Step '构建前端（npm run build）'
    $oldVersionEnv = $env:LACTSSL_LITE_VERSION
    $oldBuildTimeEnv = $env:BUILD_TIME
    try {
        $env:LACTSSL_LITE_VERSION = $Version
        $env:BUILD_TIME = $BuildTime
        Invoke-Native -FilePath $NpmExe -ArgumentList @('run', 'build') -WorkingDirectory $WebDir
    }
    finally {
        $env:LACTSSL_LITE_VERSION = $oldVersionEnv
        $env:BUILD_TIME = $oldBuildTimeEnv
    }
}

# ---------------------------------------------------------------------------
# 2. 嵌入资源：复制前端 + gzip 旁路文件
# ---------------------------------------------------------------------------

Write-Step '复制前端资源到 internal/webui/dist'
if (Test-Path -LiteralPath $WebUIEmbed) {
    Remove-Item -LiteralPath $WebUIEmbed -Recurse -Force
}
New-Item -ItemType Directory -Path $WebUIEmbed -Force | Out-Null
Copy-Item -Path (Join-Path $WebDist '*') -Destination $WebUIEmbed -Recurse -Force

Write-Step '生成前端 gzip 预压缩文件'
$compressExtensions = @('.js', '.css', '.svg', '.html', '.json', '.txt', '.map')
$webFiles = Get-ChildItem -LiteralPath $WebUIEmbed -Recurse -File | Where-Object {
    $compressExtensions -contains $_.Extension.ToLowerInvariant()
}
foreach ($file in $webFiles) {
    $gzPath = "$($file.FullName).gz"
    Compress-GzipFile -Source $file.FullName -Destination $gzPath
    # 压缩后反而更大时删除 .gz，运行时回退到原始文件。
    if ((Get-Item -LiteralPath $gzPath).Length -ge $file.Length) {
        Remove-Item -LiteralPath $gzPath -Force
    }
}

Write-Step '压缩语言包到 internal/i18n/dist'
if (Test-Path -LiteralPath $I18nEmbed) {
    Remove-Item -LiteralPath $I18nEmbed -Recurse -Force
}
New-Item -ItemType Directory -Path $I18nEmbed -Force | Out-Null
$localeFiles = @(Get-ChildItem -LiteralPath $I18nLocales -Filter '*.json' -File)
if ($localeFiles.Count -eq 0) {
    throw "未找到语言包：$I18nLocales/*.json"
}
foreach ($file in $localeFiles) {
    Compress-GzipFile -Source $file.FullName -Destination (Join-Path $I18nEmbed "$($file.Name).gz")
}

# ---------------------------------------------------------------------------
# 3. Go 二进制
# ---------------------------------------------------------------------------

Write-Step '编译 Go 二进制'
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

$Tags = 'embed nomsgpack validator_novalidatefn'
$LdFlags = "-s -w -X 'lactssl/internal/api.Version=$Version' " +
    "-X 'lactssl/internal/api.BuildTime=$BuildTime' " +
    "-X 'lactssl/internal/api.BuildArch=windows/$Arch' " +
    "-extldflags '-static'"

$goArgs = @(
    'build',
    '-trimpath',
    '-buildvcs=false',
    '-buildmode=exe',
    '-tags', $Tags,
    '-ldflags', $LdFlags,
    '-o', $BinPath,
    './cmd/server'
)

$oldEnv = @{
    CGO_ENABLED = $env:CGO_ENABLED
    GOOS        = $env:GOOS
    GOARCH      = $env:GOARCH
    CC          = $env:CC
    CGO_CFLAGS  = $env:CGO_CFLAGS
}
try {
    $env:CGO_ENABLED = '1'
    $env:GOOS = 'windows'
    $env:GOARCH = $Arch
    $env:CC = $CCExe
    # musl 相关宏仅用于 Linux，构建 Windows 时显式清除，避免继承外部环境。
    Remove-Item Env:CGO_CFLAGS -ErrorAction SilentlyContinue

    Invoke-Native -FilePath $GoExe -ArgumentList $goArgs -WorkingDirectory $RepoRoot
}
finally {
    $env:CGO_ENABLED = $oldEnv.CGO_ENABLED
    $env:GOOS = $oldEnv.GOOS
    $env:GOARCH = $oldEnv.GOARCH
    $env:CC = $oldEnv.CC
    $env:CGO_CFLAGS = $oldEnv.CGO_CFLAGS
}

# ---------------------------------------------------------------------------
# 4. 校验和与压缩包
# ---------------------------------------------------------------------------

Write-Step '生成 SHA256 校验和'
$hash = (Get-FileHash -LiteralPath $BinPath -Algorithm SHA256).Hash.ToLowerInvariant()
$hashPath = "$BinPath.sha256"
[System.IO.File]::WriteAllText(
    $hashPath,
    "$hash  $BinName`n",
    [System.Text.UTF8Encoding]::new($false)
)

if (-not $NoZip) {
    Write-Step '打包 zip'
    if (Test-Path -LiteralPath $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }
    Compress-Archive -LiteralPath $BinPath -DestinationPath $ZipPath -CompressionLevel Optimal
}

$binSize = [math]::Round((Get-Item -LiteralPath $BinPath).Length / 1MB, 2)
Write-Host ''
Write-Host '构建完成' -ForegroundColor Green
Write-Host "  二进制: $BinPath ($binSize MB)"
Write-Host "  校验和: $hashPath"
if (-not $NoZip) {
    $zipSize = [math]::Round((Get-Item -LiteralPath $ZipPath).Length / 1MB, 2)
    Write-Host "  压缩包: $ZipPath ($zipSize MB)"
}
