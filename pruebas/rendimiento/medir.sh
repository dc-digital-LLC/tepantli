#!/usr/bin/env bash
# Mide `pqc-scan codigo` en proyectos públicos grandes y compara con las huellas de proyectos.json.
# Uso: bash pruebas/rendimiento/medir.sh [CARPETA_TEMPORAL]   (clona con --depth 1; se borra al terminar)
set -euo pipefail
AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RAIZ="$(cd "$AQUI/../.." && pwd)"
TMP="${1:-/tmp/perf}"
export PYTHONPATH="$RAIZ/escaner"
mkdir -p "$TMP"; trap 'rm -rf "$TMP"' EXIT
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/golang/go.git "$TMP/go"
git -C "$TMP/go" sparse-checkout set src/crypto
for r in rustls/rustls phpseclib/phpseclib jwtk/jjwt; do git clone -q --depth 1 "https://github.com/$r.git" "$TMP/$(basename "$r")"; done
for d in go rustls phpseclib jjwt; do
  /usr/bin/env bash -c "TIMEFORMAT='%R s'; time python3 -W ignore -m tepantli codigo '$TMP/$d' --json '$TMP/$d.json' > /dev/null" || true
  python3 -I - "$TMP/$d.json" "$AQUI/proyectos.json" "$d" <<'PY'
import hashlib, json, sys
res = json.load(open(sys.argv[1]))
clave = [(h.get("regla"), h.get("nivel"), h.get("algoritmo"), h.get("archivo"), h.get("linea"), h.get("contexto")) for h in res["hallazgos"]]
huella = hashlib.sha256(json.dumps(clave, ensure_ascii=False).encode()).hexdigest()
esp = {"go": 0, "rustls": 1, "phpseclib": 2, "jjwt": 3}[sys.argv[3]]
p = json.load(open(sys.argv[2]))["proyectos"][esp]
print(sys.argv[3], len(clave), "hallazgos;", "IGUAL" if huella == p["sha256"] else "DISTINTO (otro commit o cambió el escáner)")
PY
done
