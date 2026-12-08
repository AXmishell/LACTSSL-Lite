#Requires -Version 7.0
<#
.SYNOPSIS
    检查插件文件哈希。
.DESCRIPTION
    第一阶段检查每个 Lua 首行声明的配套文件哈希与实际 plugin.json /
    i18n.json / icon.svg 是否一致；第二阶段检查索引中的 Lua 哈希。
#>
[CmdletBinding()]
param(
    [string]$Root = 'plugins/main',
    [string]$Index = 'plugins/plugins.json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $RepoRoot
$ExitCode = 0
try {
    & go run ./tools/pluginindex check -root $Root -index $Index
    $ExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}
exit $ExitCode
