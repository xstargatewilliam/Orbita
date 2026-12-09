@echo off
chcp 65001 >nul
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
echo.
echo  Isto faz a janela "Deseja permitir que este aplicativo faca alteracoes?"
echo  aparecer na tela normal (sem escurecer), para o Órbita conseguir ve-la e clicar nela.
echo.
echo  ATENCAO: a area segura existe para impedir que programas maliciosos cliquem
echo  em "Sim" sozinhos. Desligando, voce abre mao de um pouco dessa protecao.
echo  Para voltar ao normal, use RELIGAR-AREA-SEGURA.bat.
echo.
choice /c SN /m "Deseja desligar a area segura agora"
if errorlevel 2 goto fim
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v PromptOnSecureDesktop /t REG_DWORD /d 0 /f >nul
echo.
echo  Feito! A area segura esta DESLIGADA. Lembre de abrir o Órbita com INICIAR-COMO-ADMIN.bat.
:fim
echo.
pause
