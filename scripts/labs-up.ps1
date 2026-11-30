# Start Tier 1 OWASP A05 lab victims in Docker Desktop on Windows.
# Reachable from Windows at http://127.0.0.1:4101 & :4102
# and from Kali VMware host-only network at http://192.168.137.1:4101 & :4102.

$ErrorActionPreference = "Stop"
$ComposeFile = Join-Path $PSScriptRoot "..\test-targets\a05-labs\docker-compose.yml"

docker compose -f $ComposeFile up -d --build
Write-Host ""
Write-Host "Tier 1 A05 Labs started:" -ForegroundColor Green
Write-Host "  express-lab : http://127.0.0.1:4101 (Kali: http://192.168.137.1:4101)"
Write-Host "  python-lab  : http://127.0.0.1:4102 (Kali: http://192.168.137.1:4102)"
