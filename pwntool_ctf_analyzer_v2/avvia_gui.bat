@echo off
setlocal
set "PYTHON=%~dp0.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
  echo Ambiente virtuale non trovato. Eseguire prima setup.bat --NoLaunch
  exit /b 1
)
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
"%PYTHON%" -m pwntool.gui %*
