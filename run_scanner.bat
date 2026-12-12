@echo off
setlocal
cd /d "%~dp0"
echo Starting RAT Scanner...
python -m rat_scanner %*
echo.
pause
