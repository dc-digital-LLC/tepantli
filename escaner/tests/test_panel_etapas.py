import json
import re

import pytest

from tepantli.historial import cargar, etapas, guardar
from tepantli.historial.panel import generar
from tepantli.modelo import Hallazgo, Resultado

HOY = "2026-12-11"
PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcomplies\b|\bguaranteed\b"


def _res(hallazgos=None):
    hs = hallazgos if hallazgos is not None else [
        Hallazgo("PQC-RSA-001", "rojo", "codigo", "RSA-2048", "Usa RSA.", "Cambia a ML-KEM.", archivo="app.py", linea=3),
        Hallazgo("PQC-RSA-001", "rojo", "codigo", "RSA-2048", "Usa RSA.", "Cambia a ML-KEM.", archivo="b.py", linea=1),
        Hallazgo("PQC-RSA-001", "rojo", "codigo", "RSA-2048", "Usa RSA.", "Cambia a ML-KEM.", archivo="c.py", linea=1),
        Hallazgo("PQC-TLS-012", "amarillo", "tls", "TLS 1.2", "Sin híbrido.", "Activa X25519MLKEM768.",
                 objetivo="ejemplo.mx:443"),
        Hallazgo("PQC-OK-001", "verde", "codigo", "ML-KEM-768", "Bien.", "Nada.", archivo="d.py", linea=1)]
    return json.loads(Resultado("codigo", "/repo", hs, fecha="2026-11-05T10:00:00+00:00").a_json())


def _pagina(**kw):
    return generar([_res()], hoy=HOY, **kw)


SECCIONES = ["inventario", "riesgo", "arquitectura", "integracion", "pruebas", "ruta"]


def test_seis_secciones_y_pestanas():
    t = _pagina()
    for s in SECCIONES:
        assert f"id='{s}'" in t and f"href='#{s}'" in t
    assert "Tus proveedores" in t


def test_inventario_con_filtro():
    t = _pagina()
    assert "data-nivel='rojo'" in t and "data-filtro='amarillo'" in t and "RSA-2048" in t


def test_calculadora_presente():
    t = _pagina()
    for i in ("mosca-x", "mosca-y", "mosca-z", "mosca-resultado"):
        assert f"id=\"{i}\"" in t
    assert 'value="2035"' in t


def test_mosca():
    assert etapas.mosca(10, 3, 9) == "tarde"
    assert etapas.mosca(3, 3, 7) == "justo"
    assert etapas.mosca(2, 2, 20) == "a tiempo"


def test_plan_cambia_valores():
    plan = {"quantum_threat_year": 2050, "stages": [{"id": "S1", "target_date": "2027-02-01"}]}
    t = generar([_res()], hoy=HOY, plan=plan)
    assert 'value="2050"' in t and "2027-02-01" in t


def test_mosca_igual_que_reportes():
    from tepantli.reportes import plan as P
    for x in range(0, 15):
        for y in range(0, 6):
            for z in range(0, 16):
                nombre = {1: "a tiempo", 2: "justo", 3: "tarde"}[P.mosca_factor(x, y, z)]
                assert etapas.mosca(x, y, z) == nombre


def test_mismos_numeros_panel_resumen_y_eua():
    """Panel, resumen del dueño y reporte EUA usan reportes/plan.py: mismos puntos, etapas y fechas."""
    from tepantli.historial import estado_actual
    from tepantli.reportes import eua
    from tepantli.reportes.resumen import resumen_dueno
    esc = [_res()]
    plan = {"stages": [{"id": "S1", "target_date": "2027-03-01"}]}
    d = etapas.datos_plan(estado_actual(esc), None, plan, esc)
    ing = eua.construir(esc, None, plan=plan)
    assert [(f["regla"], f["puntos"], f["etapa"]) for f in d["matriz"]] == \
        [(f["rule"], f["score"], f["stage"]) for f in ing["risk_matrix"]]
    assert [(x["id"], x["fecha_objetivo"]) for x in d["etapas"]] == \
        [(x["id"], x["target_date"][:10]) for x in ing["migration_plan"]["stages"]]
    fechas = {x["id"]: x["fecha_objetivo"] for x in d["etapas"]}
    for p in resumen_dueno(estado_actual(esc), None, plan)["problemas"]:
        assert p["fecha_objetivo"] == fechas[p["etapa"]]
    t = generar(esc, hoy=HOY, plan=plan)
    for x in d["etapas"]:
        assert x["fecha_objetivo"] in t
    for f in d["matriz"]:
        assert f"<td>{f['puntos']}</td>" in t


def test_arquitectura_regado():
    fs = etapas.arquitectura([_res()])
    assert {"algoritmo": "RSA-2048", "lugares": 3, "hallazgos": 3, "estado": "regado"} in fs
    assert "criptoágil" in _pagina()


def test_pruebas_con_arreglos():
    arr = [{"archivo": "/x/d.py", "fecha": "2026-12-01T10:00:00", "tipo": "tls", "cambios": ["a"], "deshecho": False},
           {"archivo": "/x/app.py", "fecha": "2026-12-02T10:00:00", "tipo": "tls", "cambios": ["b"], "deshecho": False},
           {"archivo": "/x/otro.py", "fecha": "2026-12-03T10:00:00", "tipo": "tls", "cambios": [], "deshecho": False}]
    assert [etapas.verificar_arreglo(a, [_res()]) for a in arr] == ["sí", "no", "desconocido"]
    t = generar([_res()], hoy=HOY, arreglos=arr)
    assert "ver-si" in t and "ver-no" in t and "ver-desconocido" in t


def test_hoja_de_ruta_etapas():
    t = _pagina()
    for s in ("S0", "S1", "S2", "S3", "S4"):
        assert f"<b>{s}</b>" in t


def test_sin_recursos_externos_ni_envio():
    t = _pagina()
    assert "http://" not in t and "https://" not in t
    for p in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "<link", "src=", "@import"):
        assert p not in t


def test_escapado_de_texto_del_usuario():
    mal = "<script>alert(1)</script>"
    h = Hallazgo("PQC-X", "rojo", "codigo", mal, mal, mal, archivo=mal, linea=1)
    arr = [{"archivo": mal, "fecha": mal, "tipo": mal, "cambios": [mal]}]
    r = json.loads(Resultado("codigo", mal, [h], fecha="2026-11-05T10:00:00+00:00").a_json())
    t = generar([r], hoy=HOY, arreglos=arr, plan={"activos": {mal: {"sensibilidad": 3}}})
    assert mal not in t
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in t


def test_sin_palabras_prohibidas():
    for t in (_pagina(), generar([], hoy=HOY)):
        assert not re.search(PROHIBIDAS, t.lower())


def test_datos_vacios():
    t = generar([], hoy=HOY)
    for s in SECCIONES:
        assert f"id='{s}'" in t
    assert "Todavía no hay datos" in t and 'id="mosca-x"' in t


def test_json_sin_resumen(tmp_path):
    d = _res()
    del d["resumen"]
    p = tmp_path / "x.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    carpeta = tmp_path / "h"
    carpeta.mkdir()
    (carpeta / "a.json").write_text(json.dumps(d), encoding="utf-8")
    es = cargar(carpeta)
    assert es[0]["resumen"]["rojo"] == 3
    assert "RSA-2048" in generar([d], hoy=HOY)  # también directo, sin pasar por cargar


def test_cli_con_plan_y_arreglos(tmp_path, monkeypatch):
    from tepantli.cli import main
    monkeypatch.chdir(tmp_path)
    guardar_p = tmp_path / "r.json"
    guardar_p.write_text(json.dumps(_res()), encoding="utf-8")
    guardar(guardar_p, tmp_path / "h")
    (tmp_path / "plan.json").write_text("{ no es json", encoding="utf-8")
    (tmp_path / "arr.json").write_text("[1, 2]", encoding="utf-8")
    salida = tmp_path / "p.html"
    assert main(["panel", "--carpeta", str(tmp_path / "h"), "--salida", str(salida),
                 "--plan", "plan.json", "--arreglos", "arr.json"]) == 0
    assert "id='ruta'" in salida.read_text(encoding="utf-8")


# ---------------------------------------------------------------- R4.26: arreglos pendientes en "Pruebas"

def _escaneo_con_nginx(tmp_path):
    (tmp_path / "nginx.conf").write_text("server {\n    listen 443 ssl;\n    ssl_certificate_key /k;\n"
                                         "    ssl_protocols TLSv1 TLSv1.2;\n}\n")
    h = Hallazgo("PQC-IAC-001", "amarillo", "codigo", "TLS", "x", "y", archivo="nginx.conf", linea=4)
    return json.loads(Resultado("codigo", str(tmp_path), [h], fecha="2026-11-05T10:00:00+00:00").a_json())


def test_pruebas_lista_pendientes_con_comandos(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # R27.9 (V-1): la raíz de validación es la carpeta de trabajo
    esc = _escaneo_con_nginx(tmp_path)
    antes = (tmp_path / "nginx.conf").read_bytes()
    t = generar([esc], hoy=HOY)
    assert "pqc-scan arreglar pendientes --uno 1" in t and "pqc-scan arreglar pendientes --aplicar 1" in t
    assert (tmp_path / "nginx.conf").read_bytes() == antes and not (tmp_path / ".pqc").exists()
    assert "El panel no ejecuta nada" in t
    assert not re.findall(r"https?://", t.split("id='pruebas'")[1].split("id='ruta'")[0])


def test_pruebas_estados_del_registro(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # R27.9 (V-1): la raíz de validación es la carpeta de trabajo
    esc = _escaneo_con_nginx(tmp_path)
    clave = str((tmp_path / "nginx.conf").resolve())
    base = {"archivo": clave, "fecha": "2026-12-01T10:00:00", "tipo": "nginx", "cambios": ["a"]}
    casos = [({**base, "modo": "propuesto", "deshecho": True}, "Propuesto"),
             ({**base, "deshecho": False}, "Aplicado"),
             ({**base, "deshecho": False, "verificacion": {"resultado": "si"}}, "Verificado"),
             ({**base, "deshecho": True}, "Deshecho")]
    for entrada, etiqueta in casos:
        d = etapas.datos_pendientes([esc], [entrada])
        assert d and d[0]["estado"] == etiqueta.lower().replace("propuesto", "propuesto")
        t = generar([esc], hoy=HOY, arreglos=[entrada])
        assert f">{etiqueta}</td>" in t


def test_pruebas_sin_pendientes_no_pone_la_tabla():
    assert "Arreglos pendientes" not in _pagina()
