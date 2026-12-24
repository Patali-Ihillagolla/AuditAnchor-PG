<#
.SYNOPSIS
  One-time developer setup for AuditAnchor-PG on Windows 11.
.DESCRIPTION
  1. Checks Python (3.10+) and Docker.
  2. Creates .venv and installs the project with development tools.
  3. Creates .env and .env.test from the templates with freshly generated random passwords
     (existing files are never overwritten unless -Force) and restricts them to your account.
  Nothing secret is printed.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\windows\setup.ps1
#>
[CmdletBinding()]
param(
    [switch]$Force,           # regenerate .env / .env.test even if they exist (rotates passwords)
    [switch]$SkipDockerCheck  # do not require Docker (e.g. only running unit tests)
)
. (Join-Path $PSScriptRoot '_common.ps1')
$root = Get-RepoRoot
Set-Location $root

# ---- 1. prerequisites -------------------------------------------------------------------------
function Find-Python {
    foreach ($candidate in @(@('py', '-3'), @('python'), @('python3'))) {
        $cmd = Get-Command $candidate[0] -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $extra = @()
        if ($candidate.Count -gt 1) { $extra = $candidate[1..($candidate.Count - 1)] }
        $out = & $candidate[0] @extra -c "import sys; print('%d.%d' % sys.version_info[:2])"
        if ($LASTEXITCODE -ne 0) { continue }
        $parts = ($out | Select-Object -First 1).Trim().Split('.')
        if ([int]$parts[0] -gt 3 -or ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 10)) {
            return , (@($candidate[0]) + $extra)
        }
    }
    throw "Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH')."
}

$python = Find-Python
Write-Host "Python found: $($python -join ' ')"

if (-not $SkipDockerCheck) {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker was not found. Install Docker Desktop (WSL 2 backend) or re-run with -SkipDockerCheck."
    }
    & docker compose version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "'docker compose' (Compose v2) is not available. Update Docker Desktop." }
    Write-Host "Docker Compose found."
}

# ---- 2. virtual environment -------------------------------------------------------------------
$venv = Join-Path $root '.venv'
if (-not (Test-Path -LiteralPath $venv)) {
    $extra = @()
    if ($python.Count -gt 1) { $extra = $python[1..($python.Count - 1)] }
    Invoke-Native $python[0] ($extra + @('-m', 'venv', $venv))
}
$venvPython = Get-VenvPython
Invoke-Native $venvPython @('-m', 'pip', 'install', '--disable-pip-version-check', '--quiet', '-e', '.[dev]')
Write-Host "Dependencies installed in .venv"

# ---- 3. env files with generated secrets ------------------------------------------------------
function New-EnvFile {
    param([string]$Template, [string]$Target)
    $targetPath = Join-Path $root $Target
    if ((Test-Path -LiteralPath $targetPath) -and -not $Force) {
        Write-Host "$Target already exists - left unchanged (use -Force to regenerate)."
        return
    }
    $lines = Get-Content -LiteralPath (Join-Path $root $Template)
    $result = foreach ($line in $lines) {
        if ($line -match '^[A-Z_]+_PASSWORD=REPLACE_ME\s*$') {
            ($line -replace 'REPLACE_ME\s*$', (New-RandomSecret))
        } else { $line }
    }
    Write-Utf8NoBom $targetPath (($result -join "`n") + "`n")
    Protect-SecretFile $targetPath
    Write-Host "Created $Target with generated passwords (readable only by your account)."
}
New-EnvFile '.env.example' '.env'
New-EnvFile '.env.test.example' '.env.test'

Invoke-Native $venvPython @('-m', 'auditanchor', 'check-config', '--profile', 'dev')
Invoke-Native $venvPython @('-m', 'auditanchor', 'check-config', '--profile', 'test')
Write-Host "`nSetup complete. Next: scripts\windows\dev-env.ps1 -Action up"
