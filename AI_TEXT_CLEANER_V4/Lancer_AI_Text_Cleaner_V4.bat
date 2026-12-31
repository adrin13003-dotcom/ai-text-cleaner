@echo off
chcp 65001 >nul
cd /d "%~dp0"
py -3 AI_Text_Cleaner_V4.py
if errorlevel 1 (
 echo.
 echo Une erreur est survenue. Verifie que Python 3 est installe.
 pause
)
