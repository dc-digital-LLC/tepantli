"""El ciclo de la guía «Arregla tu repo con tu IA» (escanear, arreglar, volver a revisar, prueba) con el servidor MCP,
sobre una copia de pruebas/demo/tienda y sin red. La edición de la IA se simula."""
import json
import pathlib
import shutil

from test_mcp_cliente import VERSION_MCP, ClienteMCP

RAIZ = pathlib.Path(__file__).resolve().parents[2]
DEMO = RAIZ / "pruebas" / "demo" / "tienda"
MCP = RAIZ / "escaner" / "tepantli" / "mcp"


def test_ciclo_guia_sobre_la_demo(tmp_path):
    copia = tmp_path / "tienda"
    shutil.copytree(DEMO, copia)
    original = (DEMO / "app" / "pagos.py").read_text(encoding="utf-8")
    c = ClienteMCP(copia)
    try:
        c.pedir("initialize", {"protocolVersion": VERSION_MCP, "capabilities": {},
                               "clientInfo": {"name": "ia-simulada", "version": "0"}})
        c.notificar("notifications/initialized")
        # 1. escanear
        antes = c.llamar("escanear")["datos"]
        assert antes["resumen"]["semaforo"] == "rojo" and antes["resumen"]["rojo"] >= 5
        rojos_antes = antes["resumen"]["rojo"]
        assert any(h["regla"] == "PQC-SHA1-001" for h in antes["hallazgos"])
        # 2. arreglar: la «IA» edita pagos.py y la herramienta propone y aplica TLS
        pagos = copia / "app" / "pagos.py"
        pagos.write_text(pagos.read_text(encoding="utf-8").replace("hashlib.sha1", "hashlib.sha256"), encoding="utf-8")
        prop = c.llamar("arreglar_tls", archivo="infra/nginx.conf")["datos"]
        assert prop["aplicado"] is False and prop["diff"]
        ap = c.llamar("arreglar_tls", archivo="infra/nginx.conf", aplicar=True)
        assert not ap["isError"] and "TLSv1.3" in (copia / "infra" / "nginx.conf").read_text(encoding="utf-8")
        # 3. volver a revisar + 4. prueba
        rv = c.llamar("reverificar")["datos"]
        assert rv["prueba"]["ahora"]["rojo"] < rojos_antes
        assert rv["prueba"]["antes"]["rojo"] == rojos_antes
        assert rv["prueba"]["conteos"]["arreglados"] >= 2
        assert len(rv["prueba"]["huella_sha256"]) == 64
        assert "no es una certificación" in rv["prueba"]["aviso"].lower()
        guardada = copia / rv["prueba_guardada_en"]
        assert guardada.is_file() and json.loads(guardada.read_text(encoding="utf-8"))["prueba"]["huella_sha256"]
        # el código no viaja en las respuestas del servidor
        todo = "".join(c.crudo)
        assert "hashlib.sha1(texto" not in todo
    finally:
        c.cerrar()
    assert (DEMO / "app" / "pagos.py").read_text(encoding="utf-8") == original  # la demo no se tocó


def test_guia_es_en_son_un_par_y_cuidan_privacidad():
    es = (MCP / "GUIA-IA-10-MINUTOS.md").read_text(encoding="utf-8")
    en = (MCP / "GUIA-IA-10-MINUTOS.en.md").read_text(encoding="utf-8")
    assert "nunca sale de tu computadora" in es and "never leaves your computer" in en
    assert es.count("```") == en.count("```")
    assert "por confirmar" in es.lower() and "to be confirmed" in en.lower()
    for t in (es, en):
        assert all(f"{i}. \"" in t for i in range(1, 6))
