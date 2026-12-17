#!/usr/bin/env bash
# Instala pqc-scan y corre un primer escaneo de la carpeta actual. Un solo comando:
#
#     bash instalar.sh            (desde la raíz de este repositorio; escanea la carpeta actual)
#     bash instalar.sh pruebas/demo/tienda    (escanea la demo incluida: un resultado real en minutos)
#
# Funciona en Linux y macOS (bash 3.2+, sin herramientas de GNU). En Windows usa instalar.ps1.
#
# Privacidad: el escaneo corre en tu computadora y no manda nada a internet.
# Lo único que usa la red es `pip`, para bajar la librería `cryptography`.
#
# Mientras el repositorio es privado se instala desde la carpeta local `escaner/`.
# Cuando el titular del proyecto decida publicarlo, el comando público será (NO está activo todavía):
#     pipx install tepantli                                # si sale en PyPI (el comando sigue siendo pqc-scan)
#     pipx install "git+https://github.com/<ORGANIZACION>/tepantli#subdirectory=escaner"
set -euo pipefail

AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Idioma de los mensajes: español por defecto; PQC_IDIOMA=en los da en inglés (también lo usa pqc-scan).
t() { if [ "${PQC_IDIOMA:-es}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
FUENTE="${PQC_FUENTE:-$AQUI/escaner}"
OBJETIVO="$(cd "${1:-.}" 2>/dev/null && pwd)" || { echo "$(t "No existe la carpeta a escanear: ${1:-.}" "The folder to scan does not exist: ${1:-.}")" >&2; exit 2; }   # la carpeta que se escanea (la actual, o la que escribas)
VENV="${PQC_VENV:-$HOME/.pqc-scan/venv}"
INICIO=$(date +%s)

[ -f "$FUENTE/pyproject.toml" ] || [ -f "$FUENTE" ] || { echo "$(t "No encuentro $FUENTE/pyproject.toml. Corre este script desde la carpeta del repo (donde está instalar.sh)." "I cannot find $FUENTE/pyproject.toml. Run this script from the repo folder (where instalar.sh is).")" >&2; exit 2; }
command -v python3 >/dev/null || { echo "$(t "Hace falta Python 3.10 o más nuevo (no encuentro python3)." "Python 3.10 or newer is required (python3 not found).")" >&2; exit 2; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
  || { V="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"; echo "$(t "Tu Python es $V; hace falta 3.10 o más nuevo." "Your Python is $V; 3.10 or newer is required.")" >&2; exit 2; }

# PQC_SIN_PIPX=1 fuerza el entorno local aunque tengas pipx (no toca nada fuera de $VENV).
if [ -z "${PQC_SIN_PIPX:-}" ] && command -v pipx >/dev/null 2>&1; then
  echo "$(t "Instalando con pipx..." "Installing with pipx...")"
  pipx install --force "$FUENTE" >/dev/null || { echo "$(t "pipx no pudo instalar. Prueba sin pipx:  PQC_SIN_PIPX=1 bash instalar.sh" "pipx could not install. Try without pipx:  PQC_SIN_PIPX=1 bash instalar.sh")" >&2; exit 2; }
  PQC=pqc-scan
  command -v pqc-scan >/dev/null 2>&1 || PQC="$(pipx environment --value PIPX_BIN_DIR)/pqc-scan"
else
  echo "$(t "Instalando en un entorno local ($VENV)..." "Installing in a local environment ($VENV)...")"
  # Sin internet: PQC_VENV_SISTEMA=1 reutiliza las librerías ya instaladas (cryptography) y
  # PQC_PIP_OPCIONES="--no-index --no-build-isolation" evita que pip busque nada en la red.
  python3 -m venv ${PQC_VENV_SISTEMA:+--system-site-packages} "$VENV" >/dev/null 2>&1 || {
    echo "$(t "No pude crear el entorno en $VENV. En Debian/Ubuntu instala el módulo venv:  sudo apt install python3-venv" "I could not create the environment in $VENV. On Debian/Ubuntu install the venv module:  sudo apt install python3-venv")" >&2; exit 2; }
  # shellcheck disable=SC2086
  "$VENV/bin/python" -m pip install --quiet --disable-pip-version-check ${PQC_PIP_OPCIONES:-} "$FUENTE" || {
    echo "$(t "pip no pudo instalar (¿sin internet?). pip solo necesita red una vez, para bajar la librería cryptography. Sin red: PQC_VENV_SISTEMA=1 PQC_PIP_OPCIONES=\"--no-index --no-build-isolation\" bash instalar.sh (necesita cryptography ya instalada en tu Python)." "pip could not install (no internet?). pip only needs the network once, to download the cryptography library. Offline: PQC_VENV_SISTEMA=1 PQC_PIP_OPCIONES=\"--no-index --no-build-isolation\" bash instalar.sh (needs cryptography already installed in your Python).")" >&2; exit 2; }
  PQC="$VENV/bin/pqc-scan"
fi

FIN_INSTALAR=$(date +%s)
echo "$(t "Listo en $((FIN_INSTALAR - INICIO)) s. Primer escaneo de: $OBJETIVO (solo mira, no cambia nada)" "Done in $((FIN_INSTALAR - INICIO)) s. First scan of: $OBJETIVO (read-only, changes nothing)")"
echo
# El código de salida 1 solo significa "hay hallazgos rojos"; no es un error de instalación.
"$PQC" codigo "$OBJETIVO" || true
echo
echo "$(t "Revisando que todo esté listo (pqc-scan doctor, sin internet)..." "Checking that everything is ready (pqc-scan doctor, no internet)...")"
# doctor sale con 1 solo si algo está en rojo; aquí solo informa.
"$PQC" doctor || true
echo
echo "$(t "Para volver a escanear:  $PQC codigo RUTA" "To scan again:  $PQC codigo PATH")"
echo "Total: $(( $(date +%s) - INICIO )) s."
