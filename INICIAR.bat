@echo off
chcp 65001 >nul
title Órbita - acesso remoto
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
  py -3 orbita.py %*
  goto fim
)
where python >nul 2>nul
if %errorlevel%==0 (
  python orbita.py %*
  goto fim
)

echo.
echo  O Python nao esta instalado neste notebook.
echo  1. Abra https://www.python.org/downloads/ e clique em "Download Python"
echo  2. Na instalacao, MARQUE a caixa "Add python.exe to PATH"
echo  3. Depois, abra este arquivo INICIAR.bat de novo.
echo.
:fim
pause
