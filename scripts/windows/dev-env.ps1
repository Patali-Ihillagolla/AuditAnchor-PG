<#
.SYNOPSIS
  Start, stop and inspect the Dockerised PostgreSQL "database host" and "trust host".
.PARAMETER Action
  up      start both containers, wait until healthy, then bootstrap roles/schemas and verify
  down    stop and remove the containers (data volumes are kept for the dev profile)
  status  show container state
  logs    show recent container logs
  reset   stop and DELETE the data volumes (asks for confirmation unless -Yes)
.PARAMETER Profile
  dev (default; .env, ports 54321/54322, persistent volumes) or
  test (.env.test, ports 54331/54332, throw-away tmpfs storage)
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\windows\dev-env.ps1 -Action up
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('up', 'down', 'status', 'logs', 'reset')][string]$Action,
    [ValidateSet('dev', 'test')][string]$Profile = 'dev',
    [switch]$NoBootstrap,
    [switch]$Yes
)
. (Join-Path $PSScriptRoot '_common.ps1')
$root = Get-RepoRoot
Set-Location $root

$envFile = Get-EnvFileName $Profile
if (-not (Test-Path -LiteralPath (Join-Path $root $envFile))) {
    throw "$envFile not found. Run scripts\windows\setup.ps1 first."
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker was not found. Install and start Docker Desktop."
}
& docker info --format '{{.ServerVersion}}' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "The Docker engine is not running. Start Docker Desktop and wait until it says 'Engine running'."
}

$composeFile = "docker/compose.$Profile.yml"
$compose = @('compose', '--project-directory', $root, '--env-file', $envFile, '-f', $composeFile)

switch ($Action) {
    'up' {
        Invoke-Native 'docker' ($compose + @('up', '-d', '--wait'))
        if ($NoBootstrap) { Write-Host "Containers are healthy (bootstrap skipped)."; break }
        $py = Get-VenvPython
        Invoke-Native $py @('-m', 'auditanchor', 'bootstrap-db', '--profile', $Profile, '--component', 'db-host')
        Invoke-Native $py @('-m', 'auditanchor', 'bootstrap-db', '--profile', $Profile, '--component', 'trust-store')
        Invoke-Native $py @('-m', 'auditanchor', 'check-db', '--profile', $Profile)
        Write-Host "`nDatabase host and trust host are up, bootstrapped and verified ($Profile)."
    }
    'down' { Invoke-Native 'docker' ($compose + @('down', '--remove-orphans')) }
    'status' { Invoke-Native 'docker' ($compose + @('ps')) }
    'logs' { Invoke-Native 'docker' ($compose + @('logs', '--tail', '100')) }
    'reset' {
        if (-not $Yes) {
            $answer = Read-Host "This deletes ALL data of the '$Profile' database host and trust host. Type YES to continue"
            if ($answer -cne 'YES') { Write-Host "Aborted."; break }
        }
        Invoke-Native 'docker' ($compose + @('down', '--volumes', '--remove-orphans'))
        Write-Host "Containers and volumes removed."
    }
}
