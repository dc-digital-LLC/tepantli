"""R35.4 (O-061): herramientas MCP nuevas (delta_puntaje, certificados_por_vencer, objetos_por_hallazgo, ejemplos_arreglo,
paquete_triaje, aplicar_triaje) y la skill «tepantli-migrar» probada contra la demo vulnerable. Sin red."""
import datetime as dt
import json
import os
import pathlib
import re
import shutil

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from test_mcp_cliente import ESCANER, VERSION_MCP, ClienteMCP, _iniciar
from test_mcp_inventario import BLOQUEO, PROHIBIDAS

RAIZ = pathlib.Path(__file__).resolve().parents[2]
DEMO = RAIZ / "pruebas" / "demo" / "tienda"
MCP = RAIZ / "escaner" / "tepantli" / "mcp"
NUEVAS = ("delta_puntaje", "certificados_por_vencer", "objetos_por_hallazgo", "ejemplos_arreglo", "paquete_triaje", "aplicar_triaje")
SECRETO = "SECRETO_NOTA_PRIVADA_QQQ"


@pytest.fixture
def sin_red(tmp_path_factory, monkeypatch):
    d = tmp_path_factory.mktemp("bloqueo")
    (d / "sitecustomize.py").write_text(BLOQUEO, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", f"{d}{os.pathsep}{ESCANER}")


@pytest.fixture
def tienda(tmp_path):
    copia = tmp_path / "tienda"
    shutil.copytree(DEMO, copia)
    return copia


def _con(raiz, f, extra=()):
    c = ClienteMCP(raiz, extra)
    try:
        _iniciar(c)
        return f(c)
    finally:
        c.cerrar()


def _cert(ruta, dias, nombre):
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nombre)])
    ahora = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(ahora - dt.timedelta(days=400)).not_valid_after(ahora + dt.timedelta(days=dias)).sign(k, hashes.SHA256()))
    ruta.write_bytes(c.public_bytes(serialization.Encoding.PEM))


def test_estan_en_tools_list_y_aplicar_triaje_no_existe_en_solo_lectura(tienda, sin_red):
    normal = {t["name"]: t for t in _con(tienda, lambda c: c.pedir("tools/list")["result"]["tools"])}
    ro = {t["name"] for t in _con(tienda, lambda c: c.pedir("tools/list")["result"]["tools"], ("--solo-lectura",))}
    assert set(NUEVAS) <= set(normal) and len(normal) == 25
    assert set(NUEVAS) - {"aplicar_triaje"} <= ro and "aplicar_triaje" not in ro and len(ro) == 24
    for n in NUEVAS:
        assert normal[n]["inputSchema"]["additionalProperties"] is False
    assert normal["aplicar_triaje"]["inputSchema"]["required"] == ["anotaciones"]
    # y llamarla en solo lectura es un error de protocolo: la herramienta no existe
    r = _con(tienda, lambda c: c.pedir("tools/call", {"name": "aplicar_triaje", "arguments": {"anotaciones": []}}), ("--solo-lectura",))
    assert "error" in r
    assert not (tienda / ".pqc").exists()


def test_objetos_ejemplos_y_certificados(tienda, sin_red):
    _cert(tienda / "vieja.pem", -5, "vencido.local")
    _cert(tienda / "pronto.pem", 10, "pronto.local")
    _cert(tienda / "lejos.pem", 900, "lejos.local")
    antes = sorted(p.relative_to(tienda).as_posix() for p in tienda.rglob("*"))

    def f(c):
        return (c.llamar("objetos_por_hallazgo"), c.llamar("objetos_por_hallazgo", regla="PQC-SHA1-001"),
                c.llamar("ejemplos_arreglo", regla="PQC-SHA1-001", idioma="en"), c.llamar("ejemplos_arreglo", consulta="zzzz"),
                c.llamar("certificados_por_vencer", dias=30), c.llamar("certificados_por_vencer", dias=3650),
                c.llamar("certificados_por_vencer", dias=-1), c.llamar("objetos_por_hallazgo", regla="no valida!"))
    ind, obj, ej, nada, cert, todos, malo, mala = _con(tienda, f)
    assert ind["datos"]["modo"] == "indice" and any(r["regla"] == "PQC-SHA1-001" and r["objetos"] == 1 for r in ind["datos"]["reglas"])
    o = obj["datos"]
    assert o["total"] == 1 and o["objetos"][0]["archivo"] == "app/pagos.py" and re.fullmatch(r"t-[0-9a-f]{12}", o["objetos"][0]["id"])
    assert "aviso_datos" in o and o["incluye_codigo"] is False
    e = ej["datos"]
    assert e["total"] >= 1 and e["cambia_archivos"] is False and "hashlib.sha256(" in e["recetas"][0]["ejemplos"][0]["despues"]
    assert "hashlib.sha1(" in e["recetas"][0]["ejemplos"][0]["antes"] and e["recetas"][0]["titulo"].startswith("Python")
    assert nada["datos"]["total"] == 0 and nada["datos"]["mensaje"]
    d = cert["datos"]
    assert d["total"] == 2 and d["vencidos"] == 1
    assert d["certificados"][0]["dias_restantes"] < 0 and "vencido.local" in d["certificados"][0]["sujeto"]
    assert 0 <= d["certificados"][1]["dias_restantes"] <= 10 and "lejos.local" not in json.dumps(d)
    assert todos["datos"]["total"] == 3
    assert malo["isError"] is True and mala["isError"] is True
    assert sorted(p.relative_to(tienda).as_posix() for p in tienda.rglob("*")) == antes   # nada escrito
    assert not re.search(PROHIBIDAS, json.dumps([ind, obj, ej, cert]), re.I)
    assert "hashlib.sha1(texto" not in json.dumps([ind, obj, ej, cert])


def test_delta_puntaje(tienda, sin_red):
    def esc(fecha, rojos, amarillos):
        hs = [{"regla": "PQC-RSA-001", "nivel": "rojo", "algoritmo": "RSA-2048", "archivo": f"a{i}.py", "linea": 1} for i in range(rojos)]
        hs += [{"regla": "PQC-MD5-001", "nivel": "amarillo", "algoritmo": "MD5", "archivo": f"b{i}.py", "linea": 1} for i in range(amarillos)]
        return {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "app", "fecha": fecha, "hallazgos": hs}
    sin = _con(tienda, lambda c: c.llamar("delta_puntaje"))["datos"]
    assert sin["hay_delta"] is False and sin["mensaje"]
    h = tienda / ".pqc" / "historial"
    h.mkdir(parents=True)
    for i, e in enumerate((esc("2026-01-01T10:00:00", 1, 1), esc("2026-02-01T10:00:00", 4, 2), esc("2026-03-01T10:00:00", 2, 1))):
        (h / f"{i}.json").write_text(json.dumps(e), encoding="utf-8")
    d = _con(tienda, lambda c: c.llamar("delta_puntaje", idioma="en"))["datos"]
    o = d["objetivos"][0]
    assert d["hay_delta"] is True and (o["puntaje_antes"], o["puntaje_ahora"], o["delta"]) == (14, 7, -7) and o["tendencia"] == "mejoro"
    assert d["se_conecto_a_la_red"] is False and d["escaneo_nuevo"] is False and "lower is better" in d["unidad"]


def test_triaje_anota_y_nunca_oculta(tienda, sin_red):
    def f(c):
        antes = c.llamar("escanear")["datos"]
        pq = c.llamar("paquete_triaje")["datos"]
        ids = {h["regla"]: h["id"] for h in pq["hallazgos"]}
        r = c.llamar("aplicar_triaje", anotaciones=[
            {"id": ids["PQC-SHA1-001"], "veredicto": "confirmado", "nota": f"se usa para firmar {SECRETO}"},
            {"id": "t-000000000000", "veredicto": "confirmado"},
            {"id": ids["PQC-RSA-001"], "veredicto": "oculto"},
            {"id": ids["PQC-RSA-001"], "veredicto": "revisar_a_mano", "nota": "x" * 301}])
        pq2 = c.llamar("paquete_triaje")["datos"]
        despues = c.llamar("escanear")["datos"]
        vacia = c.llamar("aplicar_triaje", anotaciones=[])
        return antes, pq, ids, r, pq2, despues, vacia
    antes, pq, ids, r, pq2, despues, vacia = _con(tienda, f)
    assert pq["conteos"] == antes["resumen"] and pq["ya_anotados"] == 0 and "ia" not in json.dumps(pq["veredictos_permitidos"])
    d = r["datos"]
    assert d["guardadas"] == 1 and len(d["rechazadas"]) == 3 and d["hallazgos_ocultados"] == 0 and d["hallazgos_borrados"] == 0
    assert d["conteos"] == antes["resumen"]
    # los hallazgos siguen todos, con los mismos conteos y semáforo
    assert pq2["total_a_revisar"] == pq["total_a_revisar"] and pq2["ya_anotados"] == 1
    anotado = next(h for h in pq2["hallazgos"] if h["id"] == ids["PQC-SHA1-001"])
    assert anotado["triaje"]["veredicto"] == "confirmado"
    assert despues["resumen"] == antes["resumen"] and len(despues["hallazgos"]) == len(antes["hallazgos"])
    guardado = json.loads((tienda / ".pqc" / "mcp" / "triaje.json").read_text(encoding="utf-8"))
    assert list(guardado["anotaciones"]) == [ids["PQC-SHA1-001"]] and guardado["anotaciones"][ids["PQC-SHA1-001"]]["anotado_por"] == "ia"
    assert "fragmento" not in json.dumps(guardado) and vacia["isError"] is True


def test_el_codigo_de_las_nuevas_no_abre_red():
    fuente = (MCP / "nuevas.py").read_text(encoding="utf-8")
    for prohibido in ("socket", "urllib", "http.client", "requests", "subprocess"):
        assert prohibido not in fuente, prohibido
    assert "escribir_atomico" in fuente and fuente.count("escribir_atomico(") == 1   # una sola escritura: el triaje


def _pasos(texto):
    return re.findall(r"^(?:Paso|Step) (\d+): `(\w+)`", texto, re.M)


def test_skill_es_en_son_un_par():
    es = (MCP / "skills" / "tepantli-migrar" / "SKILL.md").read_text(encoding="utf-8")
    en = (MCP / "skills" / "tepantli-migrar" / "SKILL.en.md").read_text(encoding="utf-8")
    for t in (es, en):
        assert t.startswith("---\nname: tepantli-migrar") and "\ndescription: " in t.split("---")[1]
        assert not re.search(PROHIBIDAS.replace(r"\bcertificado\b|", ""), t, re.I)
    assert [x[1] for x in _pasos(es)] == [x[1] for x in _pasos(en)] and len(_pasos(es)) == 10
    assert "nunca sale de tu computadora" in es and "never leaves your computer" in en
    assert "llaves" in es.lower() and "keys" in en.lower() and es.lower().index("llaves") < es.lower().index("firmas")
    assert "nunca** los oculta" in es and "never** hides" in en


def test_skill_contra_el_ejemplo_vulnerable(tienda, sin_red):
    """Una IA ciega que solo sigue los pasos de la skill: cada herramienta existe y el ciclo baja los rojos sin tocar la demo."""
    original = (DEMO / "app" / "pagos.py").read_text(encoding="utf-8")
    pasos = [n for _, n in _pasos((MCP / "skills" / "tepantli-migrar" / "SKILL.md").read_text(encoding="utf-8"))]
    c = ClienteMCP(tienda)
    try:
        c.pedir("initialize", {"protocolVersion": VERSION_MCP, "capabilities": {}, "clientInfo": {"name": "ia-ciega", "version": "0"}})
        c.notificar("notifications/initialized")
        nombres = {t["name"] for t in c.pedir("tools/list")["result"]["tools"]}
        assert set(pasos) <= nombres
        rojos_antes = None
        ids = []
        for p in pasos:
            args = {"aplicar_triaje": {"anotaciones": [{"id": i, "veredicto": "revisar_a_mano", "nota": "pendiente de revisar"} for i in ids[:5]]},
                    "objetos_por_hallazgo": {"regla": "PQC-SHA1-001"}, "ejemplos_arreglo": {"regla": "PQC-SHA1-001"},
                    "certificados_por_vencer": {"dias": 60}, "sugerir_cambio": {"archivo": "app/pagos.py", "linea": 14},
                    "plan_arreglo": {"tipo": "java", "archivo": "infra/nginx.conf"}}.get(p, {})
            if p == "reverificar":   # la «IA» hace el cambio antes de volver a revisar
                pagos = tienda / "app" / "pagos.py"
                pagos.write_text(pagos.read_text(encoding="utf-8").replace("hashlib.sha1", "hashlib.sha256"), encoding="utf-8")
            r = c.llamar(p, **args)
            assert r["isError"] is False, (p, r)
            if p == "escanear":
                rojos_antes = r["datos"]["resumen"]["rojo"]
            if p == "paquete_triaje":
                ids = [h["id"] for h in r["datos"]["hallazgos"]]
            if p == "reverificar":
                assert r["datos"]["prueba"]["ahora"]["rojo"] < rojos_antes
            if p == "delta_puntaje":
                assert r["datos"]["hay_delta"] is False
        todo = "".join(c.crudo)
        assert "hashlib.sha1(texto" not in todo
    finally:
        c.cerrar()
    assert (DEMO / "app" / "pagos.py").read_text(encoding="utf-8") == original
