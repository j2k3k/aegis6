# Aegis-6 KERNELCON Frontend Setup — Windows PowerShell
# Run this to install dependencies and rebuild the UI after making changes.
# End users do NOT need to run this — dist/ is pre-built.

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# Check for Node.js
$nodeExists = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeExists) {
    Write-Host "Node.js not found. Attempting to install..." -ForegroundColor Yellow

    # Try winget first
    $wingetExists = Get-Command winget -ErrorAction SilentlyContinue
    if ($wingetExists) {
        Write-Host "Installing Node.js LTS via winget..."
        winget install OpenJS.NodeJS.LTS --accept-package-agreements --accept-source-agreements
        Write-Host ""
        Write-Host "Node.js installed. Please restart your terminal and run this script again." -ForegroundColor Green
        exit 0
    }

    # Try chocolatey
    $chocoExists = Get-Command choco -ErrorAction SilentlyContinue
    if ($chocoExists) {
        Write-Host "Installing Node.js LTS via Chocolatey..."
        choco install nodejs-lts -y
        Write-Host ""
        Write-Host "Node.js installed. Please restart your terminal and run this script again." -ForegroundColor Green
        exit 0
    }

    Write-Host ""
    Write-Host "ERROR: Could not auto-install Node.js." -ForegroundColor Red
    Write-Host "Please install Node.js 18+ from: https://nodejs.org/en/download" -ForegroundColor Yellow
    Write-Host "Then re-run this script." -ForegroundColor Yellow
    exit 1
}

$nodeVersion = (node -v) -replace 'v','' -split '\.' | Select-Object -First 1
if ([int]$nodeVersion -lt 18) {
    Write-Host "ERROR: Node.js 18+ required (found v$(node -v))" -ForegroundColor Red
    exit 1
}

Write-Host "Node.js $(node -v) / npm $(npm -v)" -ForegroundColor Cyan

Write-Host "Installing dependencies..."
if (Test-Path "package-lock.json") {
    npm ci
} else {
    npm install
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Building frontend..."
npm run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "Frontend built successfully!" -ForegroundColor Green
Write-Host "  Output: $PSScriptRoot\dist\"
Write-Host "  Start Aegis-6 normally - Flask will serve the new UI."
