@echo off
rem Builds MetrrGuard. Double-click this, or run it from a terminal.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1" %*
set RESULT=%ERRORLEVEL%
echo.
if not "%RESULT%"=="0" echo Build FAILED. The full output is in build.log next to this file.
pause
exit /b %RESULT%
