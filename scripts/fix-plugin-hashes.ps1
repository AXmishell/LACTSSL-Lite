#Requires -Version 7.0
<#
.SYNOPSIS
    校正插件文件哈希。
.DESCRIPTION
    第一阶段计算配套文件哈希并写回 Lua 首行；第二阶段计算 Lua 哈希并写入
    plugins/plugins.json 索引。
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
    & go run ./tools/pluginindex fix -root $Root -index $Index
    $ExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}
exit $ExitCode
