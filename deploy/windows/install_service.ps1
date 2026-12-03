<#
.SYNOPSIS
    ติดตั้ง NDCS เป็นบริการบน Windows Server (ใช้ NSSM หากมี หรือ Scheduled Task) และตั้งค่า Firewall
#>
param(
    [string]$AppDir = "C:\opt\ndcs",
    [string]$ServiceName = "NDCS",
    [string]$NssmPath = "C:\tools\nssm\nssm.exe",
    [switch]$ConfigureFirewall
)

$ErrorActionPreference = "Stop"

$PythonExe = Join-Path $AppDir ".venv\Scripts\python.exe"
$WsgiScript = Join-Path $AppDir "wsgi.py"
$LogDir = Join-Path $AppDir "logs"

if (-not (Test-Path $PythonExe)) {
    throw "ไม่พบ Python virtual environment ที่ $PythonExe"
}
if (-not (Test-Path $WsgiScript)) {
    throw "ไม่พบไฟล์ $WsgiScript"
}
if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

if (Test-Path $NssmPath) {
    Write-Host "[INFO] กำลังติดตั้ง Windows Service '$ServiceName' ด้วย NSSM..."
    & $NssmPath install $ServiceName $PythonExe $WsgiScript
    & $NssmPath set $ServiceName AppDirectory $AppDir
    & $NssmPath set $ServiceName AppStdout (Join-Path $LogDir "ndcs_stdout.log")
    & $NssmPath set $ServiceName AppStderr (Join-Path $LogDir "ndcs_stderr.log")
    & $NssmPath set $ServiceName Start SERVICE_AUTO_START
    Start-Service -Name $ServiceName
    Write-Host "[OK] Service '$ServiceName' ทำงานแล้ว"
} else {
    Write-Host "[INFO] ไม่พบ NSSM ($NssmPath) - กำลังสร้าง Scheduled Task รันตอนเปิดเครื่อง..."
    $Action = New-ScheduledTaskAction -Execute $PythonExe -Argument "`"$WsgiScript`"" -WorkingDirectory $AppDir
    $Trigger = New-ScheduledTaskTrigger -AtStartup
    $Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $ServiceName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
    Start-ScheduledTask -TaskName $ServiceName
    Write-Host "[OK] Scheduled Task '$ServiceName' พร้อมใช้งาน"
}

if ($ConfigureFirewall) {
    Write-Host "[INFO] ตั้งค่า Windows Defender Firewall เปิด HTTPS (443) และบล็อกการเข้าพอร์ต 5000 จากภายนอก..."
    New-NetFirewallRule -DisplayName "NDCS HTTPS Inbound" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -DisplayName "NDCS Block Direct 5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Block -RemoteAddress Any -ErrorAction SilentlyContinue | Out-Null
    Write-Host "[OK] ตั้งค่า Firewall เรียบร้อย"
}
