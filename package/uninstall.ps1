#Requires -Version 5.1
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "HashaGO-AI Manager"),
    [switch]$KeepData
)
$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"

Write-Host "Uninstalling HashaGO AI-Manager..." -ForegroundColor Yellow

Get-Process -Name "hashago-ai-manager" | Stop-Process -Force
Start-Sleep -Milliseconds 600

# Remove startup registry entry if present
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "HashaGO-AI Manager" -ErrorAction SilentlyContinue

# Remove shortcuts
Remove-Item -Path (Join-Path ([Environment]::GetFolderPath("Desktop")) "HashaGO-AI Manager.lnk") -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path ([Environment]::GetFolderPath("Programs")) "HashaGO-AI Manager.lnk") -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path ([Environment]::GetFolderPath("Startup")) "HashaGO-AI Manager.lnk") -Force -ErrorAction SilentlyContinue

if ($KeepData) {
    Remove-Item -Path (Join-Path $InstallDir "hashago-ai-manager.exe") -Force -ErrorAction SilentlyContinue
    Write-Host "Program file removed; rules and logs kept in $InstallDir." -ForegroundColor Green
} else {
    Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "HashaGO AI-Manager has been completely uninstalled." -ForegroundColor Green
}
