# Instala pqc-scan en Windows (PowerShell 5 o 7) y corre un primer escaneo. Equivale a instalar.sh.
#
#     powershell -ExecutionPolicy Bypass -File .\instalar.ps1     (desde la raiz de este repositorio)
#     powershell -ExecutionPolicy Bypass -File .\instalar.ps1 -Ruta pruebas\demo\tienda     (escanea la demo incluida)
#
# Para solo comprobar que se puede instalar, sin instalar nada:   .\instalar.ps1 -Probar
#
# Privacidad: el escaneo corre en tu computadora y no manda nada a internet.
# Lo unico que usa la red es `pip`, una vez, para bajar la libreria `cryptography`.
# No descarga nada de otros sitios, no pide permisos de administrador y no cambia la configuracion del sistema.
#
# Mientras el repositorio es privado se instala desde la carpeta local `escaner\` (no desde PyPI: todavia no se publica).
# Este archivo esta en ASCII a proposito: PowerShell 5 lee mal los acentos de archivos sin BOM.
param(
    [switch]$Probar,
    [string]$Ruta = ''
)
$ErrorActionPreference = 'Stop'

$Aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
$Fuente = if ($env:PQC_FUENTE) { $env:PQC_FUENTE } else { Join-Path $Aqui 'escaner' }
$Objetivo = if ($Ruta) { (Resolve-Path -LiteralPath $Ruta).Path } else { (Get-Location).Path }
$Inicio = Get-Date
# En PowerShell 5 no existe $IsWindows: ahi siempre es Windows.
$EsWindows = if (Test-Path variable:IsWindows) { $IsWindows } else { $true }

if (-not (Test-Path (Join-Path $Fuente 'pyproject.toml'))) {
    Write-Error "No encuentro $Fuente\pyproject.toml. Corre este script desde el repositorio."
    exit 2
}

# --- Python 3.10 o mas nuevo -------------------------------------------------------------
function Buscar-Python {
    foreach ($c in @(@('py', '-3'), @('python'), @('python3'))) {
        $exe = $c[0]
        if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
        $extra = @($c | Select-Object -Skip 1)
        try {
            $ok = & $exe @extra -c "import sys; print(sys.version_info >= (3, 10))" 2>$null
            if ($LASTEXITCODE -eq 0 -and $ok -eq 'True') { return ,@($exe) + $extra }
        } catch { }
    }
    return $null
}
$Py = Buscar-Python
if (-not $Py) {
    Write-Error 'Hace falta Python 3.10 o mas nuevo (python.org). Instalalo y vuelve a correr este script.'
    exit 2
}
$PyExe = $Py[0]
$PyArgs = @($Py | Select-Object -Skip 1)

# --- pipx si existe; si no, un entorno local en %LOCALAPPDATA%\pqc-scan ------------------------
$UsarPipx = (-not $env:PQC_SIN_PIPX) -and [bool](Get-Command pipx -ErrorAction SilentlyContinue)
$Base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.local' }
$Venv = if ($env:PQC_VENV) { $env:PQC_VENV } else { Join-Path $Base 'pqc-scan' }

if ($Probar) {
    Write-Host "Modo de prueba: no se instala nada."
    Write-Host "  Python: $PyExe $PyArgs"
    Write-Host ("  Camino: " + $(if ($UsarPipx) { 'pipx' } else { "entorno local en $Venv" }))
    Write-Host "  Fuente: $Fuente"
    Write-Host "  Despues correria: pqc-scan doctor y pqc-scan codigo $Objetivo"
    exit 0
}

if ($UsarPipx) {
    Write-Host 'Instalando con pipx...'
    pipx install --force $Fuente | Out-Null
    $PQC = 'pqc-scan'
} else {
    Write-Host "Instalando en un entorno local ($Venv)..."
    & $PyExe @PyArgs -m venv $Venv
    $Bin = if ($EsWindows) { Join-Path $Venv 'Scripts' } else { Join-Path $Venv 'bin' }
    $VenvPy = Join-Path $Bin $(if ($EsWindows) { 'python.exe' } else { 'python' })
    & $VenvPy -m pip install --quiet --disable-pip-version-check $Fuente
    if ($LASTEXITCODE -ne 0) { Write-Error 'No se pudo instalar pqc-scan.'; exit 2 }
    $PQC = Join-Path $Bin $(if ($EsWindows) { 'pqc-scan.exe' } else { 'pqc-scan' })
}

$Seg = [int]((Get-Date) - $Inicio).TotalSeconds
Write-Host "Listo en $Seg s."
Write-Host ''
Write-Host 'Revisando que todo este listo (pqc-scan doctor, sin internet)...'
# doctor sale con 1 solo si algo esta en rojo; aqui solo informa.
& $PQC doctor
Write-Host ''
Write-Host "Primer escaneo de: $Objetivo (solo mira, no cambia nada)"
# El codigo de salida 1 solo significa "hay hallazgos rojos"; no es un error de instalacion.
& $PQC codigo $Objetivo
Write-Host ''
Write-Host "Para volver a escanear:  $PQC codigo RUTA"
$Total = [int]((Get-Date) - $Inicio).TotalSeconds
Write-Host "Total: $Total s."
exit 0
