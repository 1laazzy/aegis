@echo off
setlocal
title Aegis Server
set "AEGIS_SERVER_DIR=%~dp0GUI-release-privacy\Aegis"
if not exist "%AEGIS_SERVER_DIR%\Aegis.exe" (
    echo Aegis.exe was not found in "%AEGIS_SERVER_DIR%".
    pause
    exit /b 1
)

powershell.exe -NoProfile -Command ^
    "function Test-AegisReady { try { $schema = Invoke-RestMethod 'http://127.0.0.1:18000/openapi.json' -TimeoutSec 1; return ($schema.paths.PSObject.Properties.Name -contains '/invites/redeem') } catch { return $false } }" ^
    "if (Test-AegisReady) { Write-Host 'Aegis server is already running.' } else {" ^
    "    Write-Host 'Starting Aegis server...'; $server = Start-Process -FilePath (Join-Path $env:AEGIS_SERVER_DIR 'Aegis.exe') -ArgumentList '--server' -WorkingDirectory $env:AEGIS_SERVER_DIR -WindowStyle Hidden -PassThru;" ^
    "    for ($i = 0; $i -lt 15; $i++) { if (Test-AegisReady) { break }; $server.Refresh(); if ($server.HasExited) { break }; Start-Sleep -Milliseconds 500 };" ^
    "    if (-not (Test-AegisReady)) { $server.Refresh(); if ($server.HasExited) { Write-Host ('Aegis exited with code ' + $server.ExitCode) }; Write-Host 'Aegis did not respond. Check TCP ports 18000 and 18765 and make sure Tailscale is connected.'; exit 1 };" ^
    "    Write-Host 'Aegis server started.' }" ^
    "Get-NetTCPConnection -State Listen -LocalPort 18000,18765 -ErrorAction SilentlyContinue | Sort-Object LocalAddress,LocalPort | Format-Table LocalAddress,LocalPort -AutoSize"
set "AEGIS_STATUS=%ERRORLEVEL%"
pause
exit /b %AEGIS_STATUS%
