"""R24.4: herramienta MCP `comparar` (qué cambió entre dos escaneos del historial): solo lectura, sin red, sin código, solo dentro de la raíz."""
import json
import os
import re

import pytest

from test_mcp_cliente import ESCANER, ClienteMCP, _iniciar
from test_mcp_inventario import BLOQUEO, PROHIBIDAS

CODIGO = "SECRETO_FRAGMENTO_ABC"


@pytest.fixture
def sin_red(tmp_path_factory, monkeypatch):
    d = tmp_path_factory.mktemp("bloqueo")
    (d / "sitecustomize.py").write_text(BLOQUEO, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", f"{d}{os.pathsep}{ESCANER}")


def _h(regla, nivel, archivo, linea, alg="RSA-2048"):
    return {"regla": regla, "nivel": nivel, "algoritmo": alg, "archivo": archivo, "linea": linea, "fragmento": CODIGO}


def _escaneo(fecha, hallazgos, objetivo="app"):
    return {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": objetivo, "fecha": fecha, "hallazgos": hallazgos}


A = _h("PQC-RSA-001", "rojo", "a.py", 3)
B = _h("PQC-MD5-001", "amarillo", "b.py", 9, "MD5")
C = _h("PQC-ECC-001", "rojo", "c.py", 5, "ECDSA-P256")


def _historial(raiz, escaneos, carpeta=".pqc/historial"):
    d = raiz / carpeta
    d.mkdir(parents=True, exist_ok=True)
    for i, e in enumerate(escaneos):
        (d / f"{i:03d}.json").write_text(json.dumps(e), encoding="utf-8")


def _con(raiz, f, extra=()):
    c = ClienteMCP(raiz, extra)
    try:
        _iniciar(c)
        return f(c)
    finally:
        c.cerrar()


def test_aparece_en_tools_list_tambien_en_solo_lectura(tmp_path, sin_red):
    for extra in ((), ("--solo-lectura",)):
        tools = _con(tmp_path, lambda c: c.pedir("tools/list")["result"]["tools"], extra)
        t = next(x for x in tools if x["name"] == "comparar")
        assert t["inputSchema"]["additionalProperties"] is False and "required" not in t["inputSchema"]
        assert set(t["inputSchema"]["properties"]) == {"historial", "objetivo", "desde", "hasta", "idioma", "limite", "cursor"}
        assert "aplicar" not in t["inputSchema"]["properties"]


def test_nuevos_resueltos_y_regresaron(tmp_path, sin_red):
    # A se arregla en el 2.º escaneo y vuelve en el 3.º; C es nuevo en el 3.º; B se arregla.
    _historial(tmp_path, [_escaneo("2026-01-01T10:00:00", [A, B]),
                          _escaneo("2026-02-01T10:00:00", [B]),
                          _escaneo("2026-03-01T10:00:00", [A, C])])
    antes = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    es, en, rojo = _con(tmp_path, lambda c: (c.llamar("comparar"), c.llamar("comparar", idioma="en"),
                                             c.llamar("comparar", limite=1)))
    d = es["datos"]
    assert es["isError"] is False and d["hay_comparacion"] is True and d["incluye_codigo"] is False
    assert d["escaneo_nuevo"] is False and d["se_conecto_a_la_red"] is False and "aviso_datos" in d
    cmp_ = d["comparaciones"][0]
    assert cmp_["antes"].startswith("2026-02-01") and cmp_["ahora"].startswith("2026-03-01")
    assert cmp_["regresaron"] == {"rojo": 1, "amarillo": 0}      # A volvió
    assert cmp_["nuevos"] == {"rojo": 1, "amarillo": 0}          # C nunca antes
    assert cmp_["resueltos"] == {"rojo": 0, "amarillo": 1}       # B
    tipos = {(x["tipo"], x["regla"], x["archivo"], x["linea"]) for x in d["detalle"]}
    assert tipos == {("regreso", "PQC-RSA-001", "a.py", 3), ("nuevo", "PQC-ECC-001", "c.py", 5), ("resuelto", "PQC-MD5-001", "b.py", 9)}
    assert d["detalle"][0]["nivel"] == "rojo" and d["detalle"][0]["tipo"] == "regreso"
    texto = json.dumps(d, ensure_ascii=False)
    assert CODIGO not in texto and str(tmp_path) not in texto and all("fragmento" not in x for x in d["detalle"])
    assert not re.search(PROHIBIDAS, json.dumps([d["aviso"], cmp_["resumen"]], ensure_ascii=False), re.I)
    assert "Entre el escaneo" in cmp_["resumen"][0] and "Between the scan" in en["datos"]["comparaciones"][0]["resumen"][0]
    assert rojo["datos"]["pagina"]["devueltos"] == 1 and rojo["datos"]["pagina"]["siguiente_cursor"] == "o1"
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*")) == antes   # no escribe nada


def test_entre_dos_fechas(tmp_path, sin_red):
    _historial(tmp_path, [_escaneo("2026-01-01T10:00:00", [A, B]),
                          _escaneo("2026-02-01T10:00:00", [B]),
                          _escaneo("2026-03-01T10:00:00", [A, C])])
    r, malo, sin = _con(tmp_path, lambda c: (c.llamar("comparar", desde="2026-01-15", hasta="2026-02-20"),
                                            c.llamar("comparar", desde="2026-03-01", hasta="2026-01-01"),
                                            c.llamar("comparar", desde="2025-01-01")))
    d = r["datos"]["comparaciones"][0]
    assert d["antes"].startswith("2026-01-01") and d["ahora"].startswith("2026-02-01")
    assert d["resueltos"] == {"rojo": 1, "amarillo": 0} and d["nuevos"] == {"rojo": 0, "amarillo": 0}
    assert malo["isError"] is True
    assert sin["datos"]["hay_comparacion"] is False and "No hay con qué comparar" in sin["datos"]["mensaje"]


def test_menos_de_dos_escaneos_o_sin_historial(tmp_path, sin_red):
    def f(c):
        return c.llamar("comparar"), c.llamar("comparar", idioma="en")
    es, en = _con(tmp_path, f)           # sin carpeta de historial
    assert es["isError"] is False and es["datos"]["hay_comparacion"] is False
    assert "No hay con qué comparar" in es["datos"]["mensaje"] and "Nothing to compare" in en["datos"]["mensaje"]
    _historial(tmp_path, [_escaneo("2026-01-01T10:00:00", [A])])
    uno, otro = _con(tmp_path, lambda c: (c.llamar("comparar"), c.llamar("comparar", objetivo="otro")))
    assert uno["datos"]["hay_comparacion"] is False and uno["datos"]["escaneos_en_historial"] == 1
    assert "No hay con qué comparar" in uno["datos"]["mensaje"] and otro["datos"]["hay_comparacion"] is False


def test_objetivo_y_rutas_absolutas_no_se_filtran(tmp_path, sin_red):
    obj = str(tmp_path.resolve() / "proyecto")
    _historial(tmp_path, [_escaneo("2026-01-01T10:00:00", [A], obj), _escaneo("2026-02-01T10:00:00", [], obj),
                          _escaneo("2026-01-01T10:00:00", [A], "/home/otro/secreto/web"),
                          _escaneo("2026-02-01T10:00:00", [], "/home/otro/secreto/web")])
    r, solo = _con(tmp_path, lambda c: (c.llamar("comparar"), c.llamar("comparar", objetivo="proyecto")))
    objetivos = {x["objetivo"] for x in r["datos"]["comparaciones"]}
    assert objetivos == {"proyecto", "web"}
    assert "/home/otro" not in json.dumps(r["datos"]) and str(tmp_path) not in json.dumps(r["datos"])
    assert [x["objetivo"] for x in solo["datos"]["comparaciones"]] == ["proyecto"]


def test_raiz_no_deja_salir_ni_seguir_enlaces(tmp_path, sin_red):
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    fuera = tmp_path / "fuera"
    _historial(fuera, [_escaneo("2026-01-01T10:00:00", [A]), _escaneo("2026-02-01T10:00:00", [])], ".")
    (raiz / "enlace").symlink_to(fuera)
    (raiz / "archivo.txt").write_text("x", encoding="utf-8")
    # un .json de historial que es enlace a un archivo de fuera se ignora
    h = raiz / ".pqc" / "historial"
    h.mkdir(parents=True)
    (h / "a.json").symlink_to(fuera / "000.json")
    (h / "b.json").symlink_to(fuera / "001.json")

    def f(c):
        return [c.llamar("comparar", historial=x) for x in ["../fuera", str(fuera), "/etc", "enlace", "archivo.txt", "no_existe"]] + [c.llamar("comparar")]
    *malos, enlaces = _con(raiz, f)
    for r in malos:
        assert r["isError"] is True and "PQC-RSA-001" not in json.dumps(r["datos"])
    assert enlaces["datos"]["hay_comparacion"] is False


def test_historial_danado_o_ajeno_se_ignora_y_argumentos_malos(tmp_path, sin_red):
    _historial(tmp_path, [_escaneo("2026-01-01T10:00:00", [A]), _escaneo("2026-02-01T10:00:00", [])])
    h = tmp_path / ".pqc" / "historial"
    (h / "roto.json").write_text("{no es json", encoding="utf-8")
    (h / "ajeno.json").write_text(json.dumps({"herramienta": "otra", "fecha": "2026-05-01"}), encoding="utf-8")
    (h / "lista.json").write_text("[1,2]", encoding="utf-8")

    def f(c):
        return (c.llamar("comparar"), c.llamar("comparar", idioma="fr"), c.llamar("comparar", desde="ayer"),
                c.llamar("comparar", limite=0), c.llamar("comparar", cursor="x"), c.llamar("comparar", aplicar=True))
    ok, *malos = _con(tmp_path, f)
    assert ok["isError"] is False and ok["datos"]["comparaciones"][0]["resueltos"]["rojo"] == 1
    assert all(m["isError"] is True for m in malos[:4])
