# Shared helpers for the AuditAnchor-PG Windows scripts. Dot-source this file; do not run it.
# Compatible with Windows PowerShell 5.1 and PowerShell 7+.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Get-RepoRoot { return $script:RepoRoot }

function Test-IsWindows { return ($env:OS -eq 'Windows_NT') }

function Get-VenvPython {
    $win = Join-Path $script:RepoRoot '.venv\Scripts\python.exe'
    $nix = Join-Path $script:RepoRoot '.venv/bin/python'
    if (Test-Path -LiteralPath $win) { return $win }
    if (Test-Path -LiteralPath $nix) { return $nix }
    throw "Virtual environment not found. Run scripts\windows\setup.ps1 first."
}

function Invoke-Native {
    # Run an external program and fail loudly on a non-zero exit code.
    param([Parameter(Mandatory)][string]$Exe, [string[]]$Arguments = @())
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "'$Exe $($Arguments -join ' ')' failed with exit code $LASTEXITCODE"
    }
}

function Get-EnvFileName {
    param([ValidateSet('dev', 'test')][string]$Profile)
    if ($Profile -eq 'dev') { return '.env' } else { return '.env.test' }
}

function Write-Utf8NoBom {
    # A byte-order mark would corrupt the first variable name in the env file.
    param([string]$Path, [string]$Text)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function New-RandomSecret {
    # 32 random bytes from the OS CSPRNG, URL-safe base64 (letters, digits, '-' and '_' only),
    # so the value is safe in .env files, Docker Compose and libpq.
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ([Convert]::ToBase64String($bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Protect-SecretFile {
    # Restrict a secrets file to the current Windows account (removes inherited access).
    param([string]$Path)
    if (-not (Test-IsWindows)) { & chmod 600 $Path; return }
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls.exe $Path /inheritance:r /grant:r "${user}:(R,W)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path (exit code $LASTEXITCODE)" }
}
