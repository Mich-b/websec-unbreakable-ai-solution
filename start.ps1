<#
.SYNOPSIS
  Starts the complete Unbreakable stack locally with one command.
.DESCRIPTION
  On first run, generates random secrets into .env (git-ignored) using a CSPRNG, then builds and starts all
  containers. Re-running is safe: existing secrets and data are kept.
  Usage:  .\start.ps1          start / update
          .\start.ps1 -Down    stop (data is kept)
#>
param([switch]$Down)
$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

if ($Down) { docker compose down; exit $LASTEXITCODE }

function New-Secret([int]$Bytes = 32) {
    $b = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()   # CSPRNG (works on PS 5.1 and 7)
    $rng.GetBytes($b); $rng.Dispose()
    -join ($b | ForEach-Object { $_.ToString('x2') })
}

if (-not (Test-Path .env)) {
    Write-Host 'Generating secrets in .env (never commit this file) ...'
    $lines = @(
        "# Generated $(Get-Date -Format s) by start.ps1 - local test secrets only",
        "POSTGRES_PASSWORD=$(New-Secret)",
        "APP_DB_PASSWORD=$(New-Secret)",
        "KC_DB_PASSWORD=$(New-Secret)",
        "FGA_DB_PASSWORD=$(New-Secret)",
        "FGA_KEY_API=$(New-Secret)",
        "FGA_KEY_INIT=$(New-Secret)",
        "KC_ADMIN_USER=kcadmin",
        "KC_ADMIN_PASSWORD=$(New-Secret 18)",
        "DEMO_PASSWORD_ALICE=$(New-Secret 12)",
        "DEMO_PASSWORD_BOB=$(New-Secret 12)",
        "DEMO_PASSWORD_CAROL=$(New-Secret 12)"
    )
    [System.IO.File]::WriteAllLines((Join-Path $PSScriptRoot '.env'), $lines)
    # Same as umask 077 in start.sh: only the current user may read the secrets.
    $envFile = Join-Path $PSScriptRoot '.env'
    $acl = Get-Acl $envFile
    $acl.SetAccessRuleProtection($true, $false)
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $acl.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'Allow')))
    Set-Acl -Path $envFile -AclObject $acl
}
New-Item -ItemType Directory -Force -Path certs | Out-Null

docker compose up -d --build --wait
if ($LASTEXITCODE -ne 0) { Write-Error 'Start failed - see: docker compose logs'; exit 1 }

Write-Host ''
Write-Host 'Unbreakable is running:' -ForegroundColor Green
Write-Host '  App:      https://app.localhost'
Write-Host '  Identity: https://auth.localhost/realms/unbreakable/account'
Write-Host '  Demo users alice / bob / carol - passwords in .env (DEMO_PASSWORD_*)'
Write-Host '  Trust certs\ca.crt once to avoid the browser certificate warning.'
