@echo off
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 goto usepython
start "" "http://127.0.0.1:8765/case-desk.html"
py -3 run_local.py
goto finish
:usepython
where python >nul 2>&1
if errorlevel 1 goto missing
start "" "http://127.0.0.1:8765/case-desk.html"
python run_local.py
goto finish
:missing
echo Install Python 3.10 or later, then run this launcher again.
:finish
pause
