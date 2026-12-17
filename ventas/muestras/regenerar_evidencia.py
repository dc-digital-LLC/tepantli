#!/usr/bin/env python3
"""Regenera el paquete de muestra «Evidencia para su auditor» (O-058) sobre la tienda de la demo (sin datos de ningún cliente real).

Uso:  python3 ventas/muestras/regenerar_evidencia.py [CARPETA_DE_SALIDA]   (por defecto ventas/muestras/evidencia-auditor)

Pasos, todos locales y en una carpeta temporal: copia la tienda, escanea (antes), aplica los arreglos de configuración en
una copia con `pqc-scan arreglar pendientes --uno N` y `--aplicar N`, escanea otra vez (después) y arma el paquete con
`pqc-scan evidencia antes.json --despues despues.json`. Fechas fijas y rutas relativas: todo sale igual cada vez,
menos `MANIFIESTO.firma.json` (la llave de firma es de un solo uso). `pqc-scan verificar` revisa huellas y firma.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

AQUI = pathlib.Path(__file__).resolve().parent
RAIZ = AQUI.parents[1]
FECHA_ANTES = "2026-12-15T12:00:00+00:00"
FECHA_DESPUES = "2026-12-15T13:00:00+00:00"
DESTINO = AQUI / "evidencia-auditor"


def _pqc(cwd: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "SystemDrive", "TEMP", "TMP", "PATH") if k in os.environ}
    return subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); del sys.argv[1]; "
                           "from tepantli.cli import main; sys.exit(main())", str(RAIZ / "escaner"), *args],
                          cwd=cwd, env=env, capture_output=True, text=True, check=False)


def _fijar(ruta: pathlib.Path, fecha: str) -> None:
    d = json.loads(ruta.read_text(encoding="utf-8"))
    d["fecha"], d["objetivo"] = fecha, "tienda (demo)"
    d["hallazgos"].sort(key=lambda h: (h.get("archivo") or "", h.get("linea") or 0, h.get("regla") or ""))
    ruta.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")


def generar(salida: pathlib.Path) -> pathlib.Path:
    with tempfile.TemporaryDirectory(prefix="tepantli-evidencia-") as tmp:
        t = pathlib.Path(tmp)
        tienda = t / "tienda"
        shutil.copytree(RAIZ / "pruebas/demo/tienda", tienda, ignore=shutil.ignore_patterns("__pycache__", "*.pem", ".pqc"))
        _pqc(tienda, "codigo", ".", "--json", str(t / "antes.json"))           # sale 1 si hay rojos
        arreglada = t / "tienda-arreglada"
        shutil.copytree(tienda, arreglada)
        pend = _pqc(arreglada, "arreglar", "pendientes", "--resultados", str(t / "antes.json")).stdout
        n = len(re.findall(r"(?m)^ +[0-9]+\. \[", pend))
        for i in range(1, n + 1):   # como la demo: primero se ve el diff (--uno), después se aplica
            _pqc(arreglada, "arreglar", "pendientes", "--resultados", str(t / "antes.json"), "--uno", str(i),
                 "--registro", str(t / "arreglos.json"))
            _pqc(arreglada, "arreglar", "pendientes", "--resultados", str(t / "antes.json"), "--aplicar", str(i),
                 "--registro", str(t / "arreglos.json"))
        _pqc(arreglada, "codigo", ".", "--json", str(t / "despues.json"))
        _fijar(t / "antes.json", FECHA_ANTES)
        _fijar(t / "despues.json", FECHA_DESPUES)
        sys.path.insert(0, str(RAIZ / "escaner"))
        from tepantli.reportes import evidencia
        if salida.exists():
            shutil.rmtree(salida)
        evidencia.escribir_paquete([json.loads((t / "antes.json").read_text(encoding="utf-8"))], salida,
                                   [json.loads((t / "despues.json").read_text(encoding="utf-8"))], "auto", None,
                                   FECHA_DESPUES)
    return salida


if __name__ == "__main__":
    destino = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else DESTINO
    print("listo:", generar(destino))
