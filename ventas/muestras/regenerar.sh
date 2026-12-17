#!/usr/bin/env bash
# Regenera las muestras de venta (reporte del dueño y resumen de la junta, ES/EN, HTML y PDF). Todo local.
set -euo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "${PYTHON:-python3}" -I "$AQUI/regenerar.py" "$@"
