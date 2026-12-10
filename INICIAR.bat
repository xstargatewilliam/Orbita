@echo off
chcp 65001 >nul
title Órbita - acesso remoto
cd /d "%~dp0"

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY goto sem_python

set "ARGS=%*"
:roda
%PY% orbita.py %ARGS%
set "SAIDA=%errorlevel%"
rem Opções como --trocar-senha valem só na primeira vez
set "ARGS="
rem 3 = porta em uso (o Órbita já está aberto em outra janela): não insiste
if "%SAIDA%"=="3" goto fim
echo.
echo  O Órbita parou (código %SAIDA%). Ligando de novo em 5 segundos...
echo  Para desligar de vez, feche esta janela.
timeout /t 5 /nobreak >nul
goto roda

:sem_python
echo.
echo  O Python nao esta instalado neste notebook.
echo  1. Abra https://www.python.org/downloads/ e clique em "Download Python"
echo  2. Na instalacao, MARQUE a caixa "Add python.exe to PATH"
echo  3. Depois, abra este arquivo INICIAR.bat de novo.
echo.
:fim
pause
