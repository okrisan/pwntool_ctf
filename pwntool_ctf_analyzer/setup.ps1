param(
    [switch]$NoLaunch,
    [switch]$Cli,
    [switch]$WithoutSymbolic
)

$ErrorActionPreference = 'Stop'
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $RootDir '.venv'
$VenvPython = Join-Path $VenvDir 'Scripts\python.exe'

function Invoke-Checked {
    param([string]$Executable, [string[]]$Arguments)
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Comando non riuscito (exit $LASTEXITCODE): $Executable $($Arguments -join ' ')"
    }
}

Write-Host ''
Write-Host '== Pwntool CTF Lab setup ==' -ForegroundColor Cyan
Write-Host "Directory: $RootDir"

$PythonCommand = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)' 2>$null
    if ($LASTEXITCODE -eq 0) { $PythonCommand = 'py' }
}
if (-not $PythonCommand -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)' 2>$null
    if ($LASTEXITCODE -eq 0) { $PythonCommand = 'python' }
}
if (-not $PythonCommand) {
    throw 'Serve Python 3.10 o superiore. Installare Python e ripetere.'
}

Push-Location $RootDir
try {
    $RequiredFiles = @('pwntool\__init__.py', 'pwntool\core.py', 'pwntool\gui.py', 'pwntool\cli.py', 'pyproject.toml')
    foreach ($RelativeFile in $RequiredFiles) {
        if (-not (Test-Path (Join-Path $RootDir $RelativeFile))) {
            throw "File del progetto mancante: $RelativeFile. Estrarre nuovamente lo ZIP completo."
        }
    }
    $env:PYTHONPATH = "$RootDir" + [IO.Path]::PathSeparator + $env:PYTHONPATH

    if (-not (Test-Path $VenvPython)) {
        Write-Host '[1/5] Creazione ambiente virtuale'
        if ($PythonCommand -eq 'py') { Invoke-Checked 'py' @('-3', '-m', 'venv', $VenvDir) }
        else { Invoke-Checked 'python' @('-m', 'venv', $VenvDir) }
    } else {
        Write-Host '[1/5] Ambiente virtuale esistente'
    }

    Write-Host '[2/5] Aggiornamento pip, setuptools e wheel'
    Invoke-Checked $VenvPython @('-m', 'pip', 'install', '--upgrade', 'pip', 'setuptools', 'wheel')

    Write-Host '[3/5] Installazione dipendenze runtime e applicazione'
    Invoke-Checked $VenvPython @('-m', 'pip', 'install', '-e', '.')

    if (-not $WithoutSymbolic) {
        Write-Host '[4/5] Installazione supporto simbolico opzionale (angr + claripy)'
        try {
            Invoke-Checked $VenvPython @('-m', 'pip', 'install', 'angr>=9.2')
        } catch {
            Write-Warning "angr non è stato installato: $($_.Exception.Message)"
            Write-Warning "Il resto dell'app è disponibile. Per riprovare: .venv\Scripts\python.exe -m pip install 'angr>=9.2'"
        }
    } else {
        Write-Host '[4/5] Supporto simbolico saltato su richiesta'
    }

    Write-Host '[5/5] Verifica dipendenze principali'
    $VerifyCode = "import importlib, pwntool; [importlib.import_module(m) for m in ('elftools','capstone','pwn','PySide6','pwntool.core','pwntool.gui','pwntool.cli')]; print('Dipendenze e moduli applicazione: OK'); print('Package:', pwntool.__file__)"
    Invoke-Checked $VenvPython @('-c', $VerifyCode)

    Write-Host ''
    Write-Host 'Setup completato.' -ForegroundColor Green
    Write-Host 'Per debugging avanzato installare facoltativamente GDB/binutils; per ELF non nativi installare QEMU user-mode e il sysroot corretto.'

    if (-not $NoLaunch) {
        if ($Cli) {
            Write-Host 'Help CLI:' -ForegroundColor Cyan
            & $VenvPython -m pwntool --help
            if ($LASTEXITCODE -ne 0) { throw "La CLI è terminata con codice $LASTEXITCODE" }
        } else {
            Write-Host 'Avvio GUI…' -ForegroundColor Cyan
            & $VenvPython -m pwntool.gui
            if ($LASTEXITCODE -ne 0) { throw "La GUI è terminata con codice $LASTEXITCODE" }
        }
    } else {
        Write-Host 'GUI non avviata. Usare .\avvia_gui.bat per avviarla.'
    }
} finally {
    Pop-Location
}
