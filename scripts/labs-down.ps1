# Stop Tier 1 OWASP A05 lab victims in Docker Desktop on Windows.

$ErrorActionPreference = "Stop"
$ComposeFile = Join-Path $PSScriptRoot "..\test-targets\a05-labs\docker-compose.yml"

docker compose -f $ComposeFile down
Write-Host "Tier 1 A05 Labs stopped." -ForegroundColor Yellow
