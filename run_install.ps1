$PSScriptRoot = Split-Path -Parent -Path $MyInvocation.MyCommand.Definition
Set-Location "$PSScriptRoot\frontend"
Write-Host "Installing frontend npm dependencies in $PSScriptRoot\frontend..."
npm.cmd install --no-audit --no-fund
Write-Host "Frontend npm install completed with exit code: $LASTEXITCODE"
Set-Location $PSScriptRoot
