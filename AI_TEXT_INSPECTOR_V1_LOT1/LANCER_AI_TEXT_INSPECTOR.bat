@echo off
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
python -B main.py
if errorlevel 1 (
    echo.
    echo Impossible de lancer AI TEXT INSPECTOR.
    echo Verifiez que Python 3.10+ est installe avec Tkinter.
    pause
)
