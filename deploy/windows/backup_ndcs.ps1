<#
.SYNOPSIS
    สคริปต์สำรองฐานข้อมูล SQLite และไฟล์กุญแจสำคัญของระบบ NDCS (Windows Server)
#>
param(
    [string]$AppDir = "C:\opt\ndcs",
    [string]$BackupRoot = "C:\backups\ndcs",
    [int]$RetentionDays = 14
)

$ErrorActionPreference = "Stop"

$PythonExe = Join-Path $AppDir ".venv\Scripts\python.exe"
$DbPath = Join-Path $AppDir "data\ndcs.db"
$KeyPath = Join-Path $AppDir "data\ndcs.key"
$EnvPath = Join-Path $AppDir ".env"
$KnownHostsPath = Join-Path $AppDir "data\known_hosts"

$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Dest = Join-Path $BackupRoot $Stamp
New-Item -ItemType Directory -Path $Dest -Force | Out-Null

if (Test-Path $DbPath) {
    $DestDb = Join-Path $Dest "ndcs.db"
    $PyCode = "import sqlite3; s=sqlite3.connect(r'$DbPath'); d=sqlite3.connect(r'$DestDb'); d.__enter__(); s.backup(d); d.__exit__(None,None,None); d.close(); s.close()"
    & $PythonExe -c $PyCode
    if ($LASTEXITCODE -ne 0) {
        throw "สำรองฐานข้อมูลไม่สำเร็จ"
    }
}

if (Test-Path $KeyPath) {
    Copy-Item -Path $KeyPath -Destination (Join-Path $Dest "ndcs.key") -Force
}

if (Test-Path $KnownHostsPath) {
    Copy-Item -Path $KnownHostsPath -Destination (Join-Path $Dest "known_hosts") -Force
}

if (Test-Path $EnvPath) {
    Copy-Item -Path $EnvPath -Destination (Join-Path $Dest ".env") -Force
}

$Cutoff = (Get-Date).AddDays(-$RetentionDays)
Get-ChildItem -Path $BackupRoot -Directory | Where-Object { $_.LastWriteTime -lt $Cutoff } | Remove-Item -Recurse -Force

Write-Host "[OK] Backup completed at $Dest"
