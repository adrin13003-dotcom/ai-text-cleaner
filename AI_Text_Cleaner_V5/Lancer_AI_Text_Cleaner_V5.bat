@echo off
chcp 65001 >nul
cd /d "%~dp0"
py -3 AI_Text_Cleaner_V5.py
if errorlevel 1 (
 echo.
 echo Une erreur est survenue. Verifiez que Python 3 avec Tkinter est installe.
 pause
)
