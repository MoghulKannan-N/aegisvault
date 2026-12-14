<#
.SYNOPSIS
    Launch AegisVault (builds frontend if missing and starts the local server).
#>
param(
    [int]$Port = 8420,
    [switch]$RebuildFrontend
)

$ErrorActionPreference = "Stop"

if ($RebuildFrontend -or -not (Test-Path "frontend/dist/index.html")) {
    Write-Host "Building AegisVault React UI..." -ForegroundColor Cyan
    Push-Location frontend
    if (-not (Test-Path "node_modules")) {
        npm install
    }
    npm run build
    Pop-Location
}

Write-Host "Starting AegisVault on http://127.0.0.1:$Port ..." -ForegroundColor Green
& ".\.venv\Scripts\aegis.exe" serve --port $Port
