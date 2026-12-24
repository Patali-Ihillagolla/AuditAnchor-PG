<#
.SYNOPSIS
  Lint and run the AuditAnchor-PG test suites.
.DESCRIPTION
  Default: ruff + unit + smoke tests (no Docker needed).
  -Integration: also starts the disposable TEST Docker stack, runs the integration tests with
  AA_REQUIRE_INTEGRATION=1 (an unreachable database FAILS instead of skipping), then stops it
  unless -KeepRunning is given.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\windows\run-tests.ps1 -Integration
#>
[CmdletBinding()]
param([switch]$Integration, [switch]$KeepRunning)
. (Join-Path $PSScriptRoot '_common.ps1')
$root = Get-RepoRoot
Set-Location $root
$py = Get-VenvPython

Invoke-Native $py @('-m', 'ruff', 'check', '.')
Invoke-Native $py @('-m', 'ruff', 'format', '--check', '.')

if (-not $Integration) {
    Invoke-Native $py @('-m', 'pytest', '-m', 'not integration')
    Write-Host "`nUnit and smoke tests passed. Add -Integration to test against PostgreSQL in Docker."
    return
}

$devEnv = Join-Path $PSScriptRoot 'dev-env.ps1'
& $devEnv -Action up -Profile test
try {
    $env:AA_REQUIRE_INTEGRATION = '1'
    Invoke-Native $py @('-m', 'pytest')
} finally {
    Remove-Item Env:\AA_REQUIRE_INTEGRATION -ErrorAction SilentlyContinue
    if (-not $KeepRunning) { & $devEnv -Action down -Profile test }
}
