#!/usr/bin/env bash
# Demo de Tepantli de punta a punta, todo local (sin red, sin cuentas).
# Uso:  bash pruebas/demo/correr-demo.sh [CARPETA_DE_SALIDA]     (por defecto /tmp/pqc-demo)
# Qué hace: copia la "tiendita" de ejemplo, genera una llave de PRUEBA, escanea, guarda historial,
# aplica los arreglos de configuración en una COPIA, vuelve a escanear y arma la carpeta de la app.
set -euo pipefail

AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RAIZ="$(cd "$AQUI/../.." && pwd)"
SALIDA="${1:-/tmp/pqc-demo}"
PY="${PYTHON:-python3}"
export PYTHONPATH="$RAIZ/escaner${PYTHONPATH:+:$PYTHONPATH}"
pqc() { "$PY" -m tepantli "$@"; }

rm -rf "$SALIDA"
mkdir -p "$SALIDA"

echo "== 1. Copio el proyecto de ejemplo y genero una llave de PRUEBA (no se sube al repo)"
cp -R "$AQUI/tienda" "$SALIDA/tienda"
"$PY" -I - "$SALIDA/tienda/tests/llave-de-prueba.pem" <<'PY'
import sys
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import rsa
llave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pem = llave.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
open(sys.argv[1], "wb").write(b"# LLAVE DE PRUEBA generada por la demo. No protege nada.\n" + pem)
PY

echo "== 2. Primer escaneo (solo mira, no cambia nada)"
cd "$SALIDA/tienda"
pqc codigo . --json "$SALIDA/antes.json" > "$SALIDA/antes.txt" || true   # sale 1 si hay rojos
head -1 "$SALIDA/antes.txt"
pqc historial guardar "$SALIDA/antes.json" --carpeta "$SALIDA/historial"
echo "   Plan de cambio escrito (ES y EN): solo texto, no aplica nada"
pqc arreglar plan --resultados "$SALIDA/antes.json" --salida "$SALIDA/PLAN-DE-CAMBIO.md" > /dev/null
pqc arreglar plan --resultados "$SALIDA/antes.json" --idioma en --salida "$SALIDA/CHANGE-PLAN.md" > /dev/null

echo "== 3. Arreglos de configuración, uno por uno, en una COPIA del proyecto"
cp -R "$SALIDA/tienda" "$SALIDA/tienda-arreglada"
cd "$SALIDA/tienda-arreglada"
pqc arreglar pendientes --resultados "$SALIDA/antes.json" > "$SALIDA/pendientes.txt"
cat "$SALIDA/pendientes.txt"
N="$(grep -cE '^ +[0-9]+\. \[' "$SALIDA/pendientes.txt" || true)"
for i in $(seq 1 "$N"); do
  pqc arreglar pendientes --resultados "$SALIDA/antes.json" --uno "$i" --registro "$SALIDA/arreglos.json" > "$SALIDA/arreglo-$i-diff.txt"
  pqc arreglar pendientes --resultados "$SALIDA/antes.json" --aplicar "$i" --registro "$SALIDA/arreglos.json" > "$SALIDA/arreglo-$i-aplicado.txt"
done

echo "== 4. Segundo escaneo (para ver qué mejoró)"
sleep 1   # el historial se ordena por segundo
pqc codigo . --json "$SALIDA/despues.json" > "$SALIDA/despues.txt" || true
head -1 "$SALIDA/despues.txt"
pqc historial guardar "$SALIDA/despues.json" --carpeta "$SALIDA/historial"

echo "== 4b. Un solo CBOM de la empresa: código + reporte EUA (CycloneDX 1.7, validado)"
cd "$SALIDA/tienda-arreglada"
pqc codigo . --cbom "$SALIDA/cbom-codigo.cdx.json" > /dev/null || true
cd "$SALIDA"
pqc reporte-eua "$SALIDA/despues.json" --historial "$SALIDA/historial" --salida "$SALIDA/eua" > /dev/null
pqc cbom --unir "$SALIDA/cbom-codigo.cdx.json" "$SALIDA/eua/cbom.cdx.json" --nombre "Tiendita (demo)" \
    --salida "$SALIDA/cbom-unido.cdx.json"

echo "== 5. Carpeta de la app (panel, resúmenes, reportes, asistente), todo sin internet"
cd "$SALIDA"
pqc app --historial "$SALIDA/historial" --arreglos "$SALIDA/arreglos.json" --salida "$SALIDA/app"
pqc app --historial "$SALIDA/historial" --arreglos "$SALIDA/arreglos.json" --salida "$SALIDA/app-proyectos" \
    --proyectos "tienda=$SALIDA/tienda-arreglada" > /dev/null

echo
echo "Listo. Abre con doble clic:  $SALIDA/app/index.html"
echo "Antes:   $(head -1 "$SALIDA/antes.txt")"
echo "Después: $(head -1 "$SALIDA/despues.txt")"
echo "CBOM unido de la empresa: $SALIDA/cbom-unido.cdx.json"
echo "Plan de cambio: $SALIDA/PLAN-DE-CAMBIO.md (y CHANGE-PLAN.md en inglés)"
echo "El proyecto original ($SALIDA/tienda) no se tocó; los arreglos fueron en $SALIDA/tienda-arreglada."
