import datetime as dt
import json
import pathlib

import pytest

from tepantli import excepciones as X
from tepantli.cli import main
from tepantli.reportes.resumen import resumen_dueno

HOY = dt.date(2026, 12, 11)
RAIZ = pathlib.Path(__file__).resolve().parents[2]


def _dia(n):
    return (HOY + dt.timedelta(days=n)).isoformat()


NUEVO = {
    "viejo.ts": "Depende del SAT",
    "sin-vence.ts": {"motivo": "Proveedor", "fecha": "2026-11-01", "aprobo_rol": "Dirección de TI"},
    "vigente.ts": {"motivo": "Proveedor", "vence": _dia(200)},
    "pronto.ts": {"motivo": "Proveedor", "vence": _dia(10), "aprobo_rol": "TI"},
    "vencida.ts": {"motivo": "Proveedor", "vence": _dia(-1)},
    "rara.ts": {"motivo": "Proveedor", "vence": "pronto"},
}


def test_formato_viejo_sigue_igual():
    viejo = {"a.ts": "motivo A", "b.ts": "motivo B"}
    assert X.vigentes(viejo, HOY) == viejo
    assert X.avisos(viejo, HOY) == []
    assert [f["estado"] for f in X.fichas(viejo, HOY)] == ["sin_vencimiento"] * 2
    # el archivo real de ClientePrueba (formato viejo) no cambia de comportamiento
    clienteprueba = json.loads((RAIZ / "pruebas/clienteprueba/excepciones.json").read_text(encoding="utf-8"))
    assert X.vigentes(clienteprueba, HOY) == clienteprueba


def test_formato_nuevo_y_estados():
    est = {f["clave"]: f for f in X.fichas(NUEVO, HOY)}
    assert est["viejo.ts"]["estado"] == "sin_vencimiento"
    assert est["sin-vence.ts"]["aprobo_rol"] == "Dirección de TI" and est["sin-vence.ts"]["fecha"] == "2026-11-01"
    assert est["vigente.ts"]["estado"] == "vigente"
    assert est["pronto.ts"]["estado"] == "por_vencer" and est["pronto.ts"]["dias"] == 10
    assert est["vencida.ts"]["estado"] == "vencida"
    assert est["rara.ts"]["estado"] == "vence_invalida"
    assert X.fichas({"x": {"motivo": "m", "vence": _dia(30)}}, HOY)[0]["estado"] == "por_vencer"   # justo 30 días
    assert X.fichas({"x": {"motivo": "m", "vence": _dia(31)}}, HOY)[0]["estado"] == "vigente"
    assert X.fichas({"x": {"motivo": "m", "vence": _dia(0)}}, HOY)[0]["estado"] == "por_vencer"   # vence hoy


def test_vencida_deja_de_ocultar():
    assert set(X.vigentes(NUEVO, HOY)) == {"viejo.ts", "sin-vence.ts", "vigente.ts", "pronto.ts"}


def test_avisos_amarillos_con_ficha():
    av = X.avisos(NUEVO, HOY)
    assert {a["regla"] for a in av} == {X.REGLA_POR_VENCER, X.REGLA_VENCIDA}
    assert all(a["nivel"] == "amarillo" and a["explicacion_en"] and a["arreglo_es"] for a in av)
    from tepantli.reportes import reglas
    ids = {r["id"] for r in reglas.catalogo()}
    assert {X.REGLA_POR_VENCER, X.REGLA_VENCIDA} <= ids


def _h(archivo):
    return {"regla": "PQC-RSA-001", "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": archivo,
            "linea": 1, "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.", "explicacion_en": "Uses RSA.",
            "arreglo_en": "Switch."}


def _escaneo(hs):
    return {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-01T10:00:00+00:00",
            "hallazgos": hs, "resumen": {"rojo": len(hs), "amarillo": 0, "verde": 0, "semaforo": "rojo"}}


def test_resumen_vencida_vuelve_a_contar():
    esc = [_escaneo([_h("vencida.ts"), _h("viejo.ts")])]
    r = resumen_dueno(esc, X.vigentes(NUEVO, HOY))
    assert r["totales"]["problemas"] == 1 and len(r["proveedor"]) == 1       # el vencido cuenta como propio
    assert r["semaforo"] == "rojo"


@pytest.fixture
def carpeta(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    hoy = dt.date.today()
    exc = {"pronto.ts": {"motivo": "Proveedor", "vence": (hoy + dt.timedelta(days=5)).isoformat(), "aprobo_rol": "TI"},
           "vencida.ts": {"motivo": "Proveedor", "vence": (hoy - dt.timedelta(days=3)).isoformat()},
           "viejo.ts": "Depende del SAT"}
    (tmp_path / "exc.json").write_text(json.dumps(exc), encoding="utf-8")
    h = tmp_path / "h"
    h.mkdir()
    (h / "a.json").write_text(json.dumps(_escaneo([_h("vencida.ts"), _h("viejo.ts"), _h("pronto.ts")])), encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n", encoding="utf-8")
    return tmp_path


def test_escaner_codigo_avisa(carpeta, capsys):
    salida = carpeta / "r.json"
    main(["codigo", "src", "--excepciones", "exc.json", "--json", str(salida)])
    d = json.loads(salida.read_text(encoding="utf-8"))
    reglas = [h["regla"] for h in d["hallazgos"]]
    assert "PQC-EXC-001" in reglas and "PQC-EXC-002" in reglas
    # el resumen del PR los menciona
    from tepantli.reportes import resumen_pr
    md = resumen_pr.generar(d)
    assert "Excepciones por vencer o vencidas (2)" in md and "vencida.ts" in md
    assert "Exceptions expiring soon or expired (2)" in resumen_pr.generar(d, idioma="en")


def test_panel_avance_y_decisiones(carpeta):
    assert main(["panel", "--carpeta", "h", "--salida", "p.html", "--excepciones", "exc.json"]) == 0
    t = (carpeta / "p.html").read_text(encoding="utf-8")
    assert "ya venció" in t and "vence el" in t   # los avisos entran al inventario del panel
    assert main(["avance", "--historial", "h", "--excepciones", "exc.json", "--salida", "av.md"]) == 0
    assert main(["app", "--historial", "h", "--excepciones", "exc.json", "--salida", "app"]) == 0
    dec = (carpeta / "app" / "decisiones.html").read_text(encoding="utf-8")
    assert "Vencida" in dec and "Vence en 5 día(s)" in dec and "TI" in dec
    assert "Cómo se escribe excepciones.json" in dec
    assert main(["app", "--idioma", "en", "--historial", "h", "--excepciones", "exc.json", "--salida", "app-en"]) == 0
    dec_en = (carpeta / "app-en" / "decisions.html").read_text(encoding="utf-8")
    assert "Expires in 5 day(s)" in dec_en and "never a person" in dec_en


def test_resumen_cli_con_vencida(carpeta):
    assert main(["resumen", "h/a.json", "--excepciones", "exc.json", "--md", "r.md"]) == 0
    md = (carpeta / "r.md").read_text(encoding="utf-8")
    assert "vencida.ts" in md or "ya venció" in md
