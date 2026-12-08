#Requires -Version 7.0
<#
.SYNOPSIS
    在 Windows 上运行 LACTSSL-Lite 的 CI 检查。

.DESCRIPTION
    与 .github/workflows/ci.yml 保持一致，在本机复现同一套检查：
      1. gofmt 格式检查（cmd、internal、tools）
      2. go vet ./...
      3. CGO_ENABLED=1 go test ./...（含插件 SDK 测试）
      4. 前端依赖安装（npm ci）与构建（npm run build，含 vue-tsc 类型检查）

    任一步失败都会在结束时汇总并以非 0 退出码结束，可直接用于本地预检或 CI。

    依赖：PowerShell 7、Go、Node.js（含 npm）、MinGW-w64 gcc（CGO /
    SQLCipher 编译需要，gcc 或 x86_64-w64-mingw32-gcc 需在 PATH 中）。

.PARAMETER SkipFmt
    跳过 gofmt 检查。

.PARAMETER SkipVet
    跳过 go vet。

.PARAMETER SkipTest
    跳过 Go 测试。

.PARAMETER SkipWeb
    跳过前端依赖安装与构建。

.PARAMETER NoInstall
    跳过 npm ci，直接使用现有的 web/node_modules。

.PARAMETER Cover
    生成合并覆盖率报告 coverage.out（仓库根目录，已被 .gitignore 忽略）。

.PARAMETER Race
    以 -race 运行 Go 测试（需要 CGO 与可用的 C 编译器）。

.PARAMETER Timeout
    Go 测试超时时间，默认 10m，对应 go test -timeout。

.EXAMPLE
    pwsh -File scripts/test-windows.ps1

.EXAMPLE
    pwsh -File scripts/test-windows.ps1 -SkipWeb -Cover

.EXAMPLE
    pwsh -File scripts/test-windows.ps1 -SkipFmt -SkipWeb -Race
#>
[CmdletBinding()]
param(
    [switch]$SkipFmt,
    [switch]$SkipVet,
    [switch]$SkipTest,
    [switch]$SkipWeb,
    [switch]$NoInstall,
    [switch]$Cover,
    [switch]$Race,
    [string]$Timeout = '10m'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

# ---------------------------------------------------------------------------
# 路径与工具
# ---------------------------------------------------------------------------

$RepoRoot = Split-Path -Parent $PSScriptRoot
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

$WebDir = Join-Path $RepoRoot 'web'
$CoverFile = Join-Path $RepoRoot 'coverage.out'

$skipped = @(
    if ($SkipFmt) { 'fmt' }
    if ($SkipVet) { 'vet' }
    if ($SkipTest) { 'test' }
    if ($SkipWeb) { 'web' }
)

Write-Host 'LACTSSL-Lite Windows CI 检查'
Write-Host "  源码目录: $RepoRoot"
Write-Host "  跳过项:   $(if ($skipped.Count -gt 0) { $skipped -join ', ' } else { '无' })"
Write-Host ''

$GoExe = $null
$GofmtExe = $null
if (-not ($SkipFmt -and $SkipVet -and $SkipTest)) {
    $GoExe = Resolve-Command 'go'
}
if (-not $SkipFmt) {
    $GofmtExe = Resolve-Command 'gofmt'
}

$NpmExe = $null
if (-not $SkipWeb) {
    $NpmExe = Resolve-Command 'npm'
}

# CGO / SQLCipher 需要 C 编译器：优先使用外部 CC，其次自动探测 MinGW-w64。
$CCExe = $null
if (-not $SkipTest) {
    $candidates = if (-not [string]::IsNullOrWhiteSpace($env:CC)) {
        @($env:CC)
    }
    else {
        @('gcc', 'x86_64-w64-mingw32-gcc')
    }

    foreach ($candidate in $candidates) {
        $found = Get-Command $candidate -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and $found.Source) {
            $CCExe = $found.Source
            break
        }
    }
    if (-not $CCExe) {
        throw "未找到 C 编译器（尝试过：$($candidates -join ', ')）。请安装 MinGW-w64，或通过环境变量 CC 指定。"
    }
}

# ---------------------------------------------------------------------------
# 检查项
# ---------------------------------------------------------------------------

# gofmt 只接受 LF。Windows 上 core.autocrlf=true 的检出会得到 CRLF，
# 这类“差异”不应判定为格式错误；真正的缩进/排版问题仍然失败。
function Test-GoFormat {
    Push-Location -LiteralPath $RepoRoot
    try {
        $reported = @(& $GofmtExe -l cmd internal tools 2>&1)
        $gofmtExit = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
    if ($gofmtExit -ne 0) {
        throw "gofmt 执行失败：$($reported -join "`n")"
    }
    $reported = @($reported | Where-Object { $_ -and $_.Trim() })
    if ($reported.Count -eq 0) {
        Write-Host '  所有 Go 文件格式正确'
        return
    }

    $realIssues = [System.Collections.Generic.List[string]]::new()
    $crlfOnly = 0
    foreach ($rel in $reported) {
        $path = Join-Path $RepoRoot $rel
        $content = [System.IO.File]::ReadAllText($path)
        if ($content.Contains("`r`n")) {
            $normalized = $content.Replace("`r`n", "`n")
            $tmp = [System.IO.Path]::GetTempFileName()
            try {
                [System.IO.File]::WriteAllText(
                    $tmp,
                    $normalized,
                    [System.Text.UTF8Encoding]::new($false)
                )
                $stillDirty = @(& $GofmtExe -l $tmp 2>&1)
                if ($LASTEXITCODE -ne 0) {
                    throw "gofmt 执行失败：$($stillDirty -join "`n")"
                }
                if (@($stillDirty | Where-Object { $_ -and $_.Trim() }).Count -eq 0) {
                    $crlfOnly++
                    continue
                }
            }
            finally {
                Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            }
        }
        $realIssues.Add($rel)
    }

    if ($crlfOnly -gt 0) {
        Write-Host "  忽略 $crlfOnly 个仅行尾为 CRLF 的文件（core.autocrlf 检出）" -ForegroundColor DarkYellow
    }

    if ($realIssues.Count -gt 0) {
        throw "以下文件需要 gofmt（可执行 gofmt -w）：`n$($realIssues -join "`n")"
    }
}

function Invoke-GoVet {
    Invoke-Native -FilePath $GoExe -ArgumentList @('vet', './...') -WorkingDirectory $RepoRoot
}

function Invoke-GoTest {
    $goArgs = @('test', '-count=1', '-timeout', $Timeout)
    if ($Race) {
        $goArgs += '-race'
    }
    if ($Cover) {
        if (Test-Path -LiteralPath $CoverFile) {
            Remove-Item -LiteralPath $CoverFile -Force
        }
        $goArgs += "-coverprofile=$CoverFile"
    }
    $goArgs += './...'

    Invoke-Native -FilePath $GoExe -ArgumentList $goArgs -WorkingDirectory $RepoRoot
}

function Invoke-WebBuild {
    $NpmStamp = Join-Path $WebDir 'node_modules/.package-lock.json'
    $needInstall = -not (Test-Path -LiteralPath $NpmStamp)
    if (-not $needInstall -and -not $NoInstall) {
        $stampTime = (Get-Item -LiteralPath $NpmStamp).LastWriteTimeUtc
        foreach ($name in @('package.json', 'package-lock.json')) {
            $file = Join-Path $WebDir $name
            if ((Get-Item -LiteralPath $file).LastWriteTimeUtc -gt $stampTime) {
                $needInstall = $true
                break
            }
        }
    }

    if ($NoInstall) {
        if (-not (Test-Path -LiteralPath (Join-Path $WebDir 'node_modules'))) {
            throw "已指定 -NoInstall，但依赖目录不存在：$(Join-Path $WebDir 'node_modules')"
        }
        Write-Host '  跳过 npm ci，复用现有 node_modules'
    }
    elseif ($needInstall) {
        Invoke-Native -FilePath $NpmExe -ArgumentList @('ci', '--no-audit', '--no-fund') -WorkingDirectory $WebDir
    }
    else {
        Write-Host '  依赖已是最新，跳过 npm ci'
    }

    # npm run build 会先执行 vue-tsc --noEmit，再做 vite 生产构建。
    Invoke-Native -FilePath $NpmExe -ArgumentList @('run', 'build') -WorkingDirectory $WebDir
}

# ---------------------------------------------------------------------------
# 执行与汇总
# ---------------------------------------------------------------------------

$checks = [System.Collections.Generic.List[object]]::new()
if (-not $SkipFmt) {
    $checks.Add([pscustomobject]@{ Name = 'gofmt 格式检查'; Action = { Test-GoFormat } })
}
if (-not $SkipVet) {
    $checks.Add([pscustomobject]@{ Name = 'go vet'; Action = { Invoke-GoVet } })
}
if (-not $SkipTest) {
    $checks.Add([pscustomobject]@{ Name = 'go test'; Action = { Invoke-GoTest } })
}
if (-not $SkipWeb) {
    $checks.Add([pscustomobject]@{ Name = '前端类型检查与构建'; Action = { Invoke-WebBuild } })
}

if ($checks.Count -eq 0) {
    Write-Host '没有要执行的检查（所有步骤均被跳过）。' -ForegroundColor Yellow
    exit 0
}

$oldEnv = @{
    CGO_ENABLED = $env:CGO_ENABLED
    CC          = $env:CC
}

$failed = [System.Collections.Generic.List[string]]::new()
$totalWatch = [System.Diagnostics.Stopwatch]::StartNew()

try {
    $env:CGO_ENABLED = '1'
    if ($CCExe) {
        $env:CC = $CCExe
    }

    foreach ($check in $checks) {
        Write-Step $check.Name
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            & $check.Action
            $watch.Stop()
            Write-Host ("    通过（{0:N1}s）" -f $watch.Elapsed.TotalSeconds) -ForegroundColor Green
        }
        catch {
            $watch.Stop()
            $failed.Add($check.Name)
            Write-Host ("    失败（{0:N1}s）：{1}" -f $watch.Elapsed.TotalSeconds, $_.Exception.Message) -ForegroundColor Red
        }
        Write-Host ''
    }
}
finally {
    $env:CGO_ENABLED = $oldEnv.CGO_ENABLED
    $env:CC = $oldEnv.CC
}

$totalWatch.Stop()

Write-Host ('总耗时 {0:N1}s' -f $totalWatch.Elapsed.TotalSeconds)
if ($failed.Count -gt 0) {
    Write-Host "CI 检查失败：$($failed -join '、')" -ForegroundColor Red
    exit 1
}

Write-Host '所有 CI 检查通过' -ForegroundColor Green
if ($Cover) {
    Write-Host "  覆盖率报告: $CoverFile"
}
exit 0
