"""Pruebas del seguimiento de proveedores (tarea 2.5): todo local, la app nunca manda correos."""
import json
import pathlib
import re
import socket

import pytest

from tepantli import seguimiento as S
from tepantli.asistente.motor import Asistente
from tepantli.cli import main
from tepantli.historial.panel import generar

FIX = pathlib.Path(__file__).parent / "datos" / "proveedores-detectados-prueba.json"
HOY = "2026-12-11"


def _escaneo():
    e = json.loads(FIX.read_text(encoding="utf-8"))
    e.setdefault("resumen", {"semaforo": "rojo", "rojo": 2, "amarillo": 1, "verde": 1})
    return e


def _datos(tmp_path=None):
    d = S.vacio()
    S.sincronizar(d, S.proveedores_de_escaneos([_escaneo()]))
    return d


def test_sincronizar_crea_borradores():
    d = _datos()
    assert set(d["proveedores"]) >= {"pac-ejemplo", "banco-ejemplo", "correo-ejemplo", "nube-ejemplo"}
    assert all(r["estado_correo"] == "borrador" for r in d["proveedores"].values())
    assert S.sincronizar(d, S.proveedores_de_escaneos([_escaneo()])) == []  # no duplica


def test_enviado_pone_recordatorio_a_15_dias():
    d = _datos()
    r = S.marcar_enviado(d, "banco-ejemplo", "2026-12-01", HOY)
    assert r["estado_correo"] == "enviado" and r["proximo_recordatorio"] == "2026-12-16"
    r = S.marcar_enviado(d, "banco-ejemplo", None, HOY)
    assert r["fecha_enviado"] == HOY and r["proximo_recordatorio"] == "2026-12-26"


def test_errores_claros():
    d = _datos()
    with pytest.raises(ValueError, match="No conozco"):
        S.marcar_enviado(d, "nadie", None, HOY)
    with pytest.raises(ValueError, match="AAAA-MM-DD"):
        S.marcar_enviado(d, "banco-ejemplo", "ayer", HOY)
    with pytest.raises(ValueError, match="futura"):
        S.marcar_enviado(d, "banco-ejemplo", "2027-01-01", HOY)
    with pytest.raises(ValueError, match="estado"):
        S.marcar_respuesta(d, "banco-ejemplo", "hola", "quizas", HOY)
    with pytest.raises(ValueError, match="resumen"):
        S.marcar_respuesta(d, "banco-ejemplo", "  ", "listo", HOY)


def test_respuesta_y_sin_respuesta_por_vencimiento():
    d = _datos()
    S.marcar_enviado(d, "banco-ejemplo", "2026-11-01", HOY)       # venció el 16 de nov
    S.marcar_enviado(d, "correo-ejemplo", "2026-12-10", HOY)      # vigente
    S.marcar_respuesta(d, "pac-ejemplo", "Dicen que en marzo", "en_camino", HOY)
    fs = {f["id"]: f for f in S.filas(S.proveedores_de_escaneos([_escaneo()]), d, HOY)}
    assert fs["banco-ejemplo"]["estado_correo"] == "sin_respuesta" and fs["banco-ejemplo"]["toca_recordar"]
    assert fs["correo-ejemplo"]["estado_correo"] == "enviado" and not fs["correo-ejemplo"]["toca_recordar"]
    assert fs["pac-ejemplo"]["estado_correo"] == "contesto" and not fs["pac-ejemplo"]["pendiente"]
    assert fs["pac-ejemplo"]["respuesta_estado"] == "en_camino"
    assert fs["nube-ejemplo"]["estado_correo"] == "no_aplica"      # ya está listo: sin correo
    pend = {f["id"] for f in S.pendientes(list(fs.values()))}
    assert "banco-ejemplo" in pend and "correo-ejemplo" in pend
    assert "pac-ejemplo" not in pend and "nube-ejemplo" not in pend


def test_cli_ciclo_completo(tmp_path, capsys):
    arch = str(tmp_path / "seg.json")
    base = ["--resultados", str(FIX), "--archivo", arch, "--hoy", HOY]
    assert main(["seguimiento", "listar", *base]) == 0
    assert "Borrador" in capsys.readouterr().out
    assert main(["seguimiento", "marcar", "banco-ejemplo", "--enviado", "--fecha", "2026-12-01", *base]) == 0
    assert "2026-12-16" in capsys.readouterr().out
    assert main(["seguimiento", "marcar", "pac-ejemplo", "--respuesta", "Salen en marzo",
                 "--estado", "en_camino", *base]) == 0
    capsys.readouterr()
    assert main(["seguimiento", "pendientes", *base]) == 0
    out = capsys.readouterr().out
    assert "Banco Ejemplo" in out and "Facturador Ejemplo" not in out
    guardado = json.loads(pathlib.Path(arch).read_text(encoding="utf-8"))
    assert guardado["proveedores"]["pac-ejemplo"]["respuesta"] == "Salen en marzo"
    # errores: código 2, sin traza
    assert main(["seguimiento", "marcar", "nadie", "--enviado", *base]) == 2
    assert main(["seguimiento", "marcar", "banco-ejemplo", "--respuesta", "x", *base]) == 2
    assert main(["seguimiento", "marcar", "banco-ejemplo", *base]) == 2


def test_panel_incluye_seccion_incrustada():
    d = _datos()
    S.marcar_enviado(d, "banco-ejemplo", "2026-11-01", HOY)
    S.marcar_respuesta(d, "pac-ejemplo", "<b>Salen en marzo</b>", "en_camino", HOY)
    h = generar([_escaneo()], None, d, HOY)
    assert "Tus proveedores" in h and "Faltan por contestar" in h
    assert "Banco Ejemplo" in h and "ya toca" in h
    assert "&lt;b&gt;Salen en marzo" in h and "<b>Salen en marzo</b>" not in h   # se escapa lo pegado a mano
    assert not re.search(r"""(src|href)\s*=\s*["']?\s*(https?:)?//""", h, re.I)
    assert "fetch(" not in h and "XMLHttpRequest" not in h and "mailto" not in h


def test_panel_sin_proveedores_no_truena():
    assert "Todavía no hay proveedores" in generar([], None, None, HOY)


def test_asistente_contesta_quien_falta():
    d = _datos()
    S.marcar_enviado(d, "banco-ejemplo", "2026-11-01", HOY)
    S.marcar_respuesta(d, "pac-ejemplo", "En marzo", "en_camino", HOY)
    a = Asistente([_escaneo()], None, d, HOY)
    r = a.responder("¿Quién no me ha contestado?")
    assert r.intencion == "seguimiento"
    assert "Banco Ejemplo" in r.texto and "ya mandaste" in r.texto.lower()
    assert "Facturador Ejemplo" in r.texto            # aparece en "ya contestaron"
    assert r.fuentes and "seguimiento.json" in r.fuentes[0].texto()
    r = a.responder("¿Qué proveedor me falta?")
    assert r.intencion == "seguimiento"
    assert "Correo Ejemplo" in r.texto and "Banco Ejemplo" in r.texto
    assert "Nube Ejemplo" not in r.texto.split("Ya contestaron")[0]
    assert "nunca" not in r.texto.lower() or "no manda" in r.texto.lower()
    # las otras preguntas de proveedor siguen igual
    assert a.responder("¿Qué le digo a mi proveedor?").intencion == "proveedor"


def test_asistente_sin_datos_no_inventa():
    r = Asistente([], None, None, HOY).responder("¿quién no me ha contestado?")
    assert r.intencion == "seguimiento" and "Todavía no tengo proveedores" in r.texto


def test_panel_trae_respuestas_precalculadas():
    d = _datos()
    S.marcar_enviado(d, "banco-ejemplo", "2026-11-01", HOY)
    h = generar([_escaneo()], None, d, HOY)
    m = re.search(r'id="asis-datos"[^>]*>(.*?)</script>', h, re.S)
    datos = json.loads(m.group(1).replace("\\u003c", "<").replace("\\u003e", ">"))
    p = {x["pregunta"]: x for x in datos}
    assert "Banco Ejemplo" in p["¿Quién no me ha contestado?"]["texto"]
    assert "Banco Ejemplo" in p["¿Qué proveedor me falta?"]["texto"]


def test_sin_red_ni_correo(monkeypatch, tmp_path):
    def prohibido(*a, **k):
        raise AssertionError("red")
    monkeypatch.setattr(socket, "socket", prohibido)
    monkeypatch.setattr(socket, "getaddrinfo", prohibido)
    arch = str(tmp_path / "s.json")
    assert main(["seguimiento", "listar", "--resultados", str(FIX), "--archivo", arch]) == 0
    fuente = pathlib.Path(S.__file__).parent
    for f in fuente.glob("*.py"):
        t = f.read_text(encoding="utf-8")
        assert not re.search(r"^\s*(import|from)\s+(smtplib|imaplib|poplib|socket|http|urllib|ssl)\b", t, re.M)
        assert not re.search(r"certificad|cumple|garantiz", t, re.I)


def test_archivo_roto_da_error_claro(tmp_path, capsys):
    arch = tmp_path / "s.json"
    arch.write_text("{no es json", encoding="utf-8")
    assert main(["seguimiento", "listar", "--resultados", str(FIX), "--archivo", str(arch)]) == 2
    assert "no se puede leer" in capsys.readouterr().err
