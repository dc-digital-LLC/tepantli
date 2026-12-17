"""R19.17: el servidor MCP aguanta repos grandes (10 mil+ hallazgos, 50 mil archivos): páginas con resumen completo, tope de
tamaño por respuesta, tiempo máximo con resultado parcial marcado, cancelación limpia y memoria acotada.

Tiempos con `time.process_time` (CPU del proceso, no reloj de pared) y tope ajustable con PQC_TOPE_TIEMPO, como en test_robustez.
Los 50 mil archivos se generan aquí (carpeta temporal); los 10 mil+ hallazgos se simulan con el escáner reemplazado.
"""
from __future__ import annotations

import json
import os
import pathlib
import time
import tracemalloc

import pytest

from tepantli.mcp import herramientas
from tepantli.mcp.control import Cancelada, Control
from tepantli.mcp.herramientas import Conector, DEFINICIONES, ErrorHerramienta
from tepantli.mcp.protocolo import Servidor
from tepantli.modelo import Hallazgo
from test_mcp_cliente import ClienteMCP, _iniciar

TOPE_CPU = float(os.environ.get("PQC_TOPE_TIEMPO", "10"))  # segundos de CPU por llamada
N_ARCHIVOS = 50_000
N_HALLAZGOS = 12_000


def _falsos(n=N_HALLAZGOS):
    hs = []
    for i in range(n):
        nivel = "rojo" if i % 3 == 0 else "amarillo"
        hs.append(Hallazgo(f"PQC-RSA-{i % 7:03d}", nivel, "codigo", "RSA-2048", "Explicación larga " * 5, "Arreglo largo " * 5,
                           archivo=f"src/mod{i % 900}/archivo{i}.py", linea=i % 500 + 1, fragmento=f"SECRETO_{i}"))
    return hs


@pytest.fixture
def conector(tmp_path, monkeypatch):
    (tmp_path / "x.py").write_text("x = 1\n")
    monkeypatch.setattr(herramientas, "escanear_ruta", lambda *a, **k: _falsos())
    return Conector(tmp_path)


@pytest.fixture(scope="module")
def arbol(tmp_path_factory):
    r = tmp_path_factory.mktemp("grande")
    for d in range(500):
        c = r / f"d{d}"
        c.mkdir()
        for j in range(N_ARCHIVOS // 500):
            (c / f"f{j}.py").write_text("x = 1\n")
    return r


def _tam(d) -> int:
    return len(json.dumps(d, ensure_ascii=False, separators=(",", ":")))


def test_paginas_con_resumen_completo_y_rojos_primero(conector):
    r = conector.escanear({"limite": 500})
    assert r["resumen"]["rojo"] == N_HALLAZGOS // 3 and r["resumen"]["amarillo"] == N_HALLAZGOS - N_HALLAZGOS // 3
    assert r["pagina"]["total"] == N_HALLAZGOS and r["pagina"]["desde"] == 0
    vistos, niveles, paginas = [], [], 0
    while True:
        assert r["resumen"]["rojo"] == N_HALLAZGOS // 3  # el resumen no se encoge al paginar
        assert r["pagina"]["restantes"] == N_HALLAZGOS - r["pagina"]["desde"] - r["pagina"]["devueltos"]
        for h in r["hallazgos"]:
            vistos.append((h["archivo"], h["linea"]))
            niveles.append(h["nivel"])
        paginas += 1
        if not r["pagina"]["siguiente_cursor"]:
            break
        assert "faltan" in r["recortado"] and r["pagina"]["siguiente_cursor"] in r["recortado"]
        r = conector.escanear({"cursor": r["pagina"]["siguiente_cursor"], "limite": 500})
    assert len(vistos) == len(set(vistos)) == N_HALLAZGOS and paginas > 20
    assert niveles == sorted(niveles, key=lambda n: {"rojo": 0, "amarillo": 1}[n])  # todos los rojos antes que los amarillos


def test_tope_de_tamano_por_respuesta_avisa_cuantos_faltan(conector, monkeypatch):
    monkeypatch.setattr(herramientas, "MAX_BYTES_RESPUESTA", 6000)
    r = conector.escanear({"limite": 2000})
    assert 0 < r["pagina"]["devueltos"] < 2000 and _tam(r) <= 6000 + 500
    assert r["pagina"]["restantes"] == N_HALLAZGOS - r["pagina"]["devueltos"] and "tope de tamaño" in r["recortado"]
    assert "SECRETO_" not in json.dumps(r)  # sin código por defecto
    # con el tope por defecto, 2000 hallazgos tampoco caben enteros
    monkeypatch.undo()
    r2 = Conector.escanear(conector, {"limite": 2000})
    assert _tam(r2) < herramientas.MAX_BYTES_RESPUESTA + 3000 and r2["pagina"]["devueltos"] < 2000


def test_cursor_invalido_o_vencido(conector):
    r = conector.escanear({"limite": 10})
    for malo in ("xyz", "e999-1:5", "o5", "e" + "1" * 50 + ":3"):
        with pytest.raises(ErrorHerramienta):
            conector.escanear({"cursor": malo})
    sig = r["pagina"]["siguiente_cursor"]
    conector.escanear({"limite": 10})  # un escaneo nuevo reemplaza al guardado (memoria acotada: una sola copia)
    with pytest.raises(ErrorHerramienta, match="cursor ya no sirve"):
        conector.escanear({"cursor": sig})


def test_memoria_acotada_con_tope_de_guardados(conector, monkeypatch):
    monkeypatch.setattr(herramientas, "MAX_GUARDADOS", 300)
    r = conector.escanear({"limite": 2000})
    assert r["pagina"]["total"] == N_HALLAZGOS and len(conector._cache["hallazgos"]) == 300  # solo 300 en memoria
    ultimo = r
    while ultimo["pagina"]["siguiente_cursor"]:
        ultimo = conector.escanear({"cursor": ultimo["pagina"]["siguiente_cursor"], "limite": 2000})
    assert "no se guardó en memoria" in ultimo["recortado"] and ultimo["resumen"]["rojo"] == N_HALLAZGOS // 3


def test_memoria_con_12_mil_hallazgos(conector):
    tracemalloc.start()
    try:
        r = conector.escanear({"limite": 200})
        while r["pagina"]["siguiente_cursor"]:
            r = conector.escanear({"cursor": r["pagina"]["siguiente_cursor"], "limite": 2000})
        pico = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert pico < 200 * 1024 * 1024, f"pico {pico // 1024 // 1024} MiB"
    assert all(h.fragmento is None for h in conector._cache["hallazgos"])  # el texto del código no se queda en memoria


def test_listas_paginadas():
    lista = list(range(250))
    pag, info = Conector._pagina_lista(lista, {"limite": 100})
    assert pag == lista[:100] and info["siguiente_cursor"] == "o100" and info["restantes"] == 150 and info["total"] == 250
    pag, info = Conector._pagina_lista(lista, {"limite": 100, "cursor": "o200"})
    assert pag == lista[200:] and info["siguiente_cursor"] is None and info["restantes"] == 0
    with pytest.raises(ErrorHerramienta):
        Conector._pagina_lista(lista, {"cursor": "basura"})


def test_esquemas_con_cursor_limite_y_tiempo():
    tools = {d["name"]: d["inputSchema"]["properties"] for d in DEFINICIONES}
    assert {"limite", "cursor", "tiempo_max"} <= set(tools["escanear"])
    assert {"limite", "cursor"} <= set(tools["proveedores"]) and {"limite", "cursor"} <= set(tools["arreglos_pendientes"])
    assert {"limite", "tiempo_max"} <= set(tools["reverificar"])


def test_tiempo_maximo_da_resultado_parcial_marcado(arbol):
    c = Conector(arbol)
    ctl = Control()
    t0 = time.process_time()
    r, error = c.llamar("escanear", {"tiempo_max": 1}, control=ctl)
    cpu = time.process_time() - t0
    assert error is False and r["parcial"] is True and r["motivo"] == "tiempo"
    assert 0 < r["archivos_revisados"] < r["archivos_total"] == N_ARCHIVOS and "PARCIAL" in r["nota_parcial"]
    assert cpu < TOPE_CPU, f"{cpu:.1f} s de CPU"
    # un resultado parcial no se guarda como último escaneo ni sirve de prueba
    assert not list((arbol / ".pqc").glob("mcp/ultimo-*.json")) if (arbol / ".pqc").exists() else True
    r2, error2 = c.llamar("reverificar", {"tiempo_max": 1}, control=Control())
    assert error2 is True and "no terminó a tiempo" in r2["mensaje"]


def test_memoria_con_50_mil_archivos(arbol):
    c = Conector(arbol)
    tracemalloc.start()
    try:
        r, _ = c.llamar("escanear", {"tiempo_max": 2}, control=Control())
        pico = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert r["parcial"] is True and pico < 300 * 1024 * 1024, f"pico {pico // 1024 // 1024} MiB"


def test_cancelacion_antes_de_empezar_y_en_medio(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text("x = 1\n")
    conector = Conector(tmp_path)
    ctl = Control()
    ctl.cancelar()
    with pytest.raises(Cancelada):
        conector.llamar("escanear", {}, control=ctl)
    assert not (tmp_path / ".pqc").exists()  # cancelada: no guardó nada
    srv = Servidor(DEFINICIONES, conector.llamar, recursos=conector)
    srv.cancelar(7)  # cancelada antes de que empiece: no se atiende ni se contesta
    assert srv.atender({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "escanear", "arguments": {}}}) is None
    ok = srv.atender({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "escanear", "arguments": {"limite": 3}}})
    assert ok["result"]["isError"] is False  # una llamada nueva no queda afectada
    assert srv.atender({"jsonrpc": "2.0", "id": 9, "method": "ping"}) == {"jsonrpc": "2.0", "id": 9, "result": {}}


def test_cancelacion_por_stdio_mientras_escanea(arbol):
    """El hilo lector recibe `notifications/cancelled` mientras el escaneo corre: para sin contestar y el servidor sigue vivo."""
    c = ClienteMCP(arbol)
    try:
        _iniciar(c)
        c.n += 1
        ident = c.n
        c._enviar({"jsonrpc": "2.0", "id": ident, "method": "tools/call",
                   "params": {"name": "escanear", "arguments": {"tiempo_max": 3600}, "_meta": {"progressToken": "t"}}})
        primera = json.loads(c.p.stdout.readline())  # avisos de progreso: el escaneo ya está corriendo
        assert primera.get("method") == "notifications/progress"
        t0 = time.monotonic()
        c._enviar({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": ident, "reason": "prueba"}})
        c.n += 1
        c._enviar({"jsonrpc": "2.0", "id": c.n, "method": "ping"})
        while True:
            m = json.loads(c.p.stdout.readline())
            assert m.get("id") != ident, "no debe contestar una llamada cancelada"
            if m.get("id") == c.n:
                break
        assert m["result"] == {} and time.monotonic() - t0 < 30
    finally:
        c.cerrar()


def test_familia_con_paginas_completas_y_sin_pisar_el_ultimo(tmp_path, monkeypatch):
    """Familia + paginación: el filtro entra antes de ordenar y guardar; `por_familia` y `resumen` van completos en cada página;
    un escaneo filtrado no pisa el último guardado que usa `reverificar`."""
    (tmp_path / "x.py").write_text("x = 1\n")
    fams = ["RSA", "TLS", "ECC"]
    hs = [Hallazgo(f"PQC-{fams[i % 3]}-{i % 5:03d}", "rojo" if i % 2 else "amarillo", "codigo", "X", "e", "a",
                   archivo=f"a{i}.py", linea=i + 1) for i in range(900)]
    monkeypatch.setattr(herramientas, "escanear_ruta", lambda *a, **k: [h for h in hs])
    c = Conector(tmp_path)
    guardados = []
    monkeypatch.setattr(c, "_guardar_ultimo", lambda *a, **k: guardados.append(1))
    r = c.escanear({"familia": "rsa", "limite": 100})
    esperado = 300
    assert r["familia"] == "RSA" and "nota_familia" in r
    assert r["resumen"]["rojo"] + r["resumen"]["amarillo"] == esperado
    assert r["por_familia"] == {"ECC": 300, "RSA": 300, "TLS": 300}
    assert r["pagina"]["total"] == esperado
    vistos = []
    while True:
        assert r["por_familia"] == {"ECC": 300, "RSA": 300, "TLS": 300}
        assert r["resumen"]["rojo"] + r["resumen"]["amarillo"] == esperado and r["familia"] == "RSA"
        vistos += [h["regla"] for h in r["hallazgos"]]
        if not r["pagina"]["restantes"]:
            break
        r = c.escanear({"cursor": r["pagina"]["siguiente_cursor"], "limite": 100})
    assert len(vistos) == esperado and all(v.startswith("PQC-RSA-") for v in vistos)
    assert not guardados  # no pisó el último escaneo
    c.escanear({"limite": 10})
    assert guardados == [1]
