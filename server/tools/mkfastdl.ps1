<#
.SYNOPSIS
FastDL-WON server tool wrapper for Windows WON HLDS servers.

.DESCRIPTION
Wraps tools/mkfastdl.py and tools/fastdl_httpd.py using server/.env.

Usage:
  .\tools\mkfastdl.ps1 build [TREE ...]   validate .env and build all (or named) trees
  .\tools\mkfastdl.ps1 check              validate .env and check each server.cfg
  .\tools\mkfastdl.ps1 validate           validate .env only
  .\tools\mkfastdl.ps1 serve [ARGS ...]   start the FastDL-WON HTTP server
  .\tools\mkfastdl.ps1 tree NAME GAMEDIR  build a single tree directly

Optional:
  -EnvFile PATH                           use an alternate .env file (default: server\.env)
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0)]
    [string]$Command = 'build',

    [string]$EnvFile = '',

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$Rest = @()
)

$ErrorActionPreference = 'Stop'

$ToolsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ServerRoot = Split-Path -Parent $ToolsDir
if ([string]::IsNullOrWhiteSpace($EnvFile)) {
    $EnvFile = Join-Path $ServerRoot '.env'
}

function Find-Python3 {
    foreach ($cand in @(
        @{ Exe = 'python'; Prefix = @() },
        @{ Exe = 'py';     Prefix = @('-3') },
        @{ Exe = 'python3'; Prefix = @() }
    )) {
        $cmd = Get-Command $cand.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        try {
            $ver = & $cmd.Source @($cand.Prefix + @('-c', 'import sys; print(sys.version_info[0])')) 2>$null
            if ($LASTEXITCODE -eq 0 -and "$ver".Trim() -eq '3') {
                return @{ Exe = $cmd.Source; Prefix = $cand.Prefix }
            }
        } catch {
            continue
        }
    }
    Write-Error 'Python 3 was not found in PATH. Install Python 3.9+ from python.org and add it to PATH.'
    exit 1
}

$py = Find-Python3
$cmdLower = $Command.ToLowerInvariant()

# Native Python commands emit warnings/progress on stderr, avoid PowerShell 5.1 NativeCommandError.
$ErrorActionPreference = 'Continue'

if ($cmdLower -in @('build', 'check', 'validate', 'tree')) {
    & $py.Exe @($py.Prefix + @('-c', 'import cryptography')) 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Error 'Python package "cryptography" is not installed. Run: python -m pip install cryptography'
        exit 1
    }
}

switch ($cmdLower) {
    'help' {
        Write-Host 'Usage: .\tools\mkfastdl.ps1 <build [TREE...] | check | validate | serve [ARGS...] | tree NAME GAMEDIR>'
        exit 0
    }
    '-h' {
        Write-Host 'Usage: .\tools\mkfastdl.ps1 <build [TREE...] | check | validate | serve [ARGS...] | tree NAME GAMEDIR>'
        exit 0
    }
    '--help' {
        Write-Host 'Usage: .\tools\mkfastdl.ps1 <build [TREE...] | check | validate | serve [ARGS...] | tree NAME GAMEDIR>'
        exit 0
    }
    'build' {
        $pyArgs = $py.Prefix + @(
            (Join-Path $ToolsDir 'mkfastdl.py'),
            '--env', $EnvFile,
            'build'
        ) + $Rest
        & $py.Exe @pyArgs
        exit $LASTEXITCODE
    }
    'check' {
        $pyArgs = $py.Prefix + @(
            (Join-Path $ToolsDir 'mkfastdl.py'),
            '--env', $EnvFile,
            'check'
        ) + $Rest
        & $py.Exe @pyArgs
        exit $LASTEXITCODE
    }
    'validate' {
        $pyArgs = $py.Prefix + @(
            (Join-Path $ToolsDir 'mkfastdl.py'),
            '--env', $EnvFile,
            'validate'
        ) + $Rest
        & $py.Exe @pyArgs
        exit $LASTEXITCODE
    }
    'tree' {
        $pyArgs = $py.Prefix + @(
            (Join-Path $ToolsDir 'mkfastdl.py'),
            'tree'
        ) + $Rest
        & $py.Exe @pyArgs
        exit $LASTEXITCODE
    }
    'serve' {
        $pyArgs = $py.Prefix + @(
            (Join-Path $ToolsDir 'fastdl_httpd.py'),
            '--env', $EnvFile
        ) + $Rest
        & $py.Exe @pyArgs
        exit $LASTEXITCODE
    }
    default {
        Write-Host 'Usage: .\tools\mkfastdl.ps1 <build [TREE...] | check | validate | serve [ARGS...] | tree NAME GAMEDIR>'
        exit 2
    }
}
