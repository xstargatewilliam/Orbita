@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "ATALHO=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Orbita.bat"
if /i "%~1"=="admin" goto admin
if /i "%~1"=="remover" goto remover

echo.
echo  Como o Órbita deve abrir quando o Windows ligar?
echo   [1] Modo normal
echo   [2] Como administrador (recomendado se voce desligou a area segura)
echo   [3] Nao abrir sozinho (desfazer)
echo.
choice /c 123 /m "Escolha"
if errorlevel 3 goto pedir_remover
if errorlevel 2 goto pedir_admin

:normal
schtasks /query /tn "Orbita" >nul 2>&1
if %errorlevel%==0 (
  echo.
  echo  O Órbita ja esta programado para abrir como administrador.
  echo  Escolha a opcao 3 primeiro para desfazer, e depois a opcao 1.
  goto fim
)
(
  echo @echo off
  echo start "Órbita" /min "%~dp0INICIAR.bat"
) > "%ATALHO%"
echo.
echo  Pronto! O Órbita vai abrir sozinho (minimizado, modo normal) quando o Windows iniciar.
goto fim

:pedir_admin
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList 'admin' -Verb RunAs"
exit /b

:admin
if exist "%ATALHO%" del "%ATALHO%"
schtasks /create /tn "Orbita" /tr "\"%~dp0INICIAR.bat\"" /sc onlogon /rl highest /f >nul
if %errorlevel% neq 0 (
  echo  Nao foi possivel criar a tarefa. Tente de novo aceitando a permissao de administrador.
  goto fim
)
echo.
echo  Pronto! O Órbita vai abrir sozinho, como administrador, quando voce entrar no Windows.
goto fim

:pedir_remover
if exist "%ATALHO%" del "%ATALHO%"
schtasks /query /tn "Orbita" >nul 2>&1
if %errorlevel%==0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList 'remover' -Verb RunAs"
  exit /b
)
echo.
echo  Pronto! O Órbita nao vai mais abrir sozinho.
goto fim

:remover
call :limpar_tarefa
echo.
echo  Pronto! O Órbita nao vai mais abrir sozinho.
goto fim

:limpar_tarefa
schtasks /delete /tn "Orbita" /f >nul 2>&1
exit /b

:fim
echo.
pause
