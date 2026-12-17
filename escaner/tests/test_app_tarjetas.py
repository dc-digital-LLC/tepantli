"""R35 (O-063): tarjetas del panel (#2), salud del escaneo (#24) y modo despacho (#18). Todo local, sin red."""
import datetime as dt
import json
import re
import struct
import zlib

import pytest

from tepantli.app.empresa import ErrorDespacho, construir_empresa
from tepantli.cli import main
from tepantli.historial import panel as P
from tepantli.historial import tarjetas as TJ

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bcomplies\b|\bguaranteed\b|\$|€|precio|price|comisi"


def _h(regla, nivel, algoritmo="RSA-2048", archivo="a.py", **extra):
    return {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": algoritmo, "archivo": archivo, "linea": 3,
            "explicacion_es": "x", "arreglo_es": "y", "explicacion_en": "x", "arreglo_en": "y", **extra}


def _esc(hs, fecha, tipo="codigo", objetivo="/p", **extra):
    return {"herramienta": "pqc-scan", "version": "x", "tipo": tipo, "objetivo": objetivo, "fecha": fecha, "hallazgos": hs, **extra}


PQ = _h("PQC-PQ-001", "verde", "ML-KEM-768", "pq.py")


def test_porcentaje_y_tendencia():
    viejo = _esc([_h("PQC-RSA-001", "rojo"), _h("PQC-RSA-001", "rojo", archivo="b.py"), PQ], "2026-11-01T10:00:00+00:00")
    nuevo = _esc([_h("PQC-RSA-001", "rojo"), PQ, _h("PQC-PQ-001", "verde", "ML-DSA-65", "c.py")], "2026-12-01T10:00:00+00:00")
    assert TJ.porcentaje(viejo["hallazgos"]) == (1, 3)
    t = TJ.tendencia([viejo, nuevo])
    assert [p["pct"] for p in t] == [33, 67] and t[0]["fecha"] == "2026-11-01"
    h = TJ.tres_tarjetas([viejo, nuevo], idioma="es")
    assert "67% ya postcuántica" in h and "subió 34 puntos" in h
    assert "67% already post-quantum" in TJ.tres_tarjetas([viejo, nuevo], idioma="en")


def test_verde_clasico_y_avisos_no_cuentan_como_pq():
    hs = [_h("PQC-SSH-010", "verde", "ed25519"), PQ,
          _h("PQC-INFO-TAMANO", "verde", "(no revisado)", evidencia={"saltado": True}),
          _h("PQC-RSA-001", "rojo", contexto="prueba")]
    assert TJ.porcentaje(hs) == (1, 2)   # ni el aviso ni lo de pruebas entran
    assert TJ.porcentaje([]) is None
    assert "no se sabe" in TJ.tres_tarjetas([], idioma="es")


def test_cobertura_dice_que_falta():
    c = TJ.cobertura([_esc([PQ], "2026-12-01T10:00:00+00:00")])
    assert c["revisado"] == ["codigo"] and c["falta"] == ["red", "proveedores"]
    c = TJ.cobertura([_esc([PQ], "2026-12-01T10:00:00+00:00"), _esc([PQ], "2026-12-01T11:00:00+00:00", "red", "web.ejemplo.com")],
                     {"proveedores": {"x": {}}})
    assert c["falta"] == []
    assert "Servers, certificates" in TJ.tres_tarjetas([_esc([PQ], "2026-12-01T10:00:00+00:00")], idioma="en")


def test_antipatrones_cuentan_solo_pendientes():
    hs = [_h("PQC-TLS-GRP-001", "amarillo", "Grupos TLS sin híbrido ML-KEM"), _h("PQC-MD5-001", "rojo", "MD5", "h.py"),
          _h("PQC-TLS-GRP-002", "verde", "X25519MLKEM768")]
    a = {x["clave"]: x for x in TJ.antipatrones([_esc(hs, "2026-12-01T10:00:00+00:00")])}
    assert set(a) == {"grupos_fijos", "hash_roto"} and a["hash_roto"]["ejemplos"] == ["h.py:3"]
    assert "ninguno" in TJ.tres_tarjetas([_esc([PQ], "2026-12-01T10:00:00+00:00")], idioma="es").lower()


@pytest.mark.parametrize("versiones,esperado", [
    (None, "no_se_sabe"),
    ({"openssl": "3.5.1", "openssh": "9.9p1", "java": "27"}, "si"),
    ({"openssl": "3.5", "openssh": "9.9", "java": "n/a"}, "si"),
    ({"openssl": "3.0.13", "openssh": "9.9", "java": "n/a"}, "no"),
    ({"openssl": "3.5", "openssh": "9.9"}, "no_se_sabe"),
    ({"openssl": "3.5", "openssh": "9.9", "java": "1.8.0_352"}, "no"),      # Java 8
    ({"openssl": "tres", "openssh": "9.9", "java": "n/a"}, "no_se_sabe"),   # lo que no se entiende no se adivina
])
def test_listo_para_cambiar(versiones, esperado):
    assert TJ.listo_para_cambiar([], versiones)["estado"] == esperado


def test_listo_usa_el_banner_ssh_mas_viejo():
    a = [_esc([_h("PQC-SSH-001", "amarillo", "x", evidencia={"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu"}),
               _h("PQC-SSH-001", "amarillo", "x", archivo=None, evidencia={"banner": "SSH-2.0-OpenSSH_9.9"})], "2026-12-01T10:00:00+00:00")]
    r = TJ.listo_para_cambiar(a, {"openssl": "3.5", "java": "n/a"})
    assert r["componentes"]["openssh"]["version"] == "8.9" and r["estado"] == "no"


def test_salud_fallos_saltados_duracion_y_viejo():
    hoy = dt.date(2026, 12, 17)
    malo = _esc([_h("PQC-CERT-000", "amarillo", "ilegible"), _h("PQC-INFO-TAMANO", "verde", "(no revisado)", evidencia={"saltado": True}),
                 _h("PQC-INFO-IMAGEN", "verde", "x", evidencia={"motivo": "capa_ilegible", "cuantos": 2, "saltado": True})],
                "2026-12-16T10:00:00+00:00", duracion_s=12.34)
    viejo_bueno = _esc([PQ], "2026-10-01T10:00:00+00:00", objetivo="/p")
    f = TJ.salud([viejo_bueno, malo], hoy)
    assert len(f) == 1 and f[0]["ultimo"] == "2026-12-16" and f[0]["bueno"] == "2026-10-01"
    assert f[0]["estado"] == "viejo" and f[0]["fallo"] == 3 and f[0]["saltado"] == 3 and f[0]["duracion"] == 12.34
    h = TJ.tarjeta_salud([viejo_bueno, malo], hoy, "es")
    assert "12.3 s" in h and "viejo (más de 30 días)" in h and "puede verse mejor de lo que está" in h
    assert "up to date" in TJ.tarjeta_salud([_esc([PQ], "2026-12-16T10:00:00+00:00")], hoy, "en")
    assert TJ.salud([_esc([PQ], "2026-12-16T10:00:00+00:00")], hoy)[0]["duracion"] is None   # sin dato: no se inventa
    assert "no se sabe" in TJ.tarjeta_salud([], hoy, "es")


def test_nunca_muestra_codigo_ni_promesas():
    e = _esc([_h("PQC-RSA-001", "rojo", fragmento="SECRETO = 'abc'")], "2026-12-01T10:00:00+00:00")
    for idioma in ("es", "en"):
        doc = P.generar([e], hoy="2026-12-17", idioma=idioma, versiones={"openssl": "<script>x</script>"})
        assert "SECRETO" not in doc and "<script>x" not in doc
        assert "tj-pq" in doc and "salud-escaneo" in doc
        assert doc.index("tj-pq") < doc.index("class=\"semaforo\"") < doc.index("salud-escaneo")
        assert not re.search(PROHIBIDAS, TJ.tres_tarjetas([e], idioma=idioma) + TJ.tarjeta_salud([e], dt.date(2026, 12, 17), idioma), re.I)


def test_pares_es_en_completos():
    def claves(d, pre=""):
        return {pre + k + (f".{s}" if isinstance(v, dict) else "") for k, v in d.items() for s in (v if isinstance(v, dict) else [None])}
    assert claves(TJ.T["es"]) == claves(TJ.T["en"])


def test_duracion_en_el_resultado_json_solo_si_se_midio():
    from tepantli.modelo import Resultado
    assert "duracion_s" not in Resultado("codigo", "/p", []).a_dict()
    assert Resultado("codigo", "/p", [], duracion_s=1.234).a_dict()["duracion_s"] == 1.23


def test_app_lee_versiones_json(tmp_path, monkeypatch):
    h = tmp_path / ".pqc" / "historial"
    h.mkdir(parents=True)
    (h / "a.json").write_text(json.dumps(_esc([PQ], "2026-12-01T10:00:00+00:00", objetivo=str(tmp_path))), encoding="utf-8")
    (tmp_path / ".pqc" / "versiones.json").write_text('{"openssl":"3.5","openssh":"9.9","java":"n/a"}', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(["app", "--salida", str(tmp_path / "app")]) == 0
    doc = (tmp_path / "app" / "index.html").read_text(encoding="utf-8")
    assert "class='listo si'" in doc


# --- modo despacho ---------------------------------------------------------------------------------------------------
def _png() -> bytes:
    def trozo(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return (b"\x89PNG\r\n\x1a\n" + trozo(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + trozo(b"IDAT", zlib.compress(b"\x00\xff\x00\x00")) + trozo(b"IEND", b""))


@pytest.fixture
def clientes(tmp_path):
    args = []
    for nombre, hs in {"Cliente Uno": [_h("PQC-RSA-001", "rojo", archivo="uno_secreto.py")], "Cliente Dos": [PQ]}.items():
        h = tmp_path / nombre / ".pqc" / "historial"
        h.mkdir(parents=True)
        (h / "a.json").write_text(json.dumps(_esc(hs, "2026-12-01T10:00:00+00:00", objetivo=str(tmp_path / nombre))), encoding="utf-8")
        args.append(f"{nombre}={tmp_path / nombre}")
    return args


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_despacho_espacios_separados_y_logo(tmp_path, clientes, idioma):
    logo = tmp_path / "logo.png"
    logo.write_bytes(_png())
    salida = tmp_path / "out"
    r = construir_empresa(clientes, salida, idioma=idioma, despacho="Despacho Ejemplo", logo=str(logo))
    portada = (salida / "index.html").read_text(encoding="utf-8")
    assert "Despacho Ejemplo" in portada and "data:image/png;base64," in portada
    assert "cliente-uno/index.html" in portada and "cliente-dos/index.html" in portada
    assert "uno_secreto" not in portada                              # la portada no mezcla detalle de clientes
    assert not (salida / "cbom-empresa.cdx.json").exists() and r["cbom"] is None
    assert not list(salida.glob("*junta*")) and not list(salida.glob("*board*"))
    for slug in ("cliente-uno", "cliente-dos"):
        panel = (salida / slug / "index.html").read_text(encoding="utf-8")
        assert "Despacho Ejemplo" in panel and "data:image/png" in panel
        assert "../index.html" not in panel and "cliente-" not in panel.replace(slug, "")   # sin enlace a la portada ni a otro cliente
        assert (salida / slug / "MANIFIESTO.sha256").exists()
        resumen = (salida / slug / ("owner-summary.html" if idioma == "en" else "resumen-dueno.html")).read_text(encoding="utf-8")
        assert "Despacho Ejemplo" in resumen and "data:image/png" in resumen   # R36: también en el resumen del dueño
    assert "uno_secreto" not in (salida / "cliente-dos" / "index.html").read_text(encoding="utf-8")
    assert not re.search(PROHIBIDAS, portada, re.I)


def test_despacho_rechaza_logo_malo(tmp_path, clientes):
    mal = tmp_path / "x.svg"
    mal.write_text("<svg onload='alert(1)'/>")
    with pytest.raises(ErrorDespacho):
        construir_empresa(clientes, tmp_path / "o1", despacho="D", logo=str(mal))
    grande = tmp_path / "g.png"
    grande.write_bytes(_png() + b"0" * (TJ_MAX := 300 * 1024))
    with pytest.raises(ErrorDespacho):
        construir_empresa(clientes, tmp_path / "o2", despacho="D", logo=str(grande))
    enlace = tmp_path / "enlace.png"
    enlace.symlink_to(tmp_path / "x.svg")
    with pytest.raises(ErrorDespacho):
        construir_empresa(clientes, tmp_path / "o3", despacho="D", logo=str(enlace))
    with pytest.raises(ErrorDespacho):
        construir_empresa(clientes, tmp_path / "o4", despacho="   ")
    with pytest.raises(ErrorDespacho):
        construir_empresa(clientes, tmp_path / "o5", logo=str(mal))


def test_despacho_nombre_se_escapa(tmp_path, clientes):
    construir_empresa(clientes, tmp_path / "o", despacho="<b>Mal</b> & Co")
    portada = (tmp_path / "o" / "index.html").read_text(encoding="utf-8")
    assert "<b>Mal</b>" not in portada and "&lt;b&gt;Mal&lt;/b&gt; &amp; Co" in portada


def test_cli_despacho(tmp_path, monkeypatch, clientes, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["app", "--despacho", "D", "--salida", str(tmp_path / "x")]) == 2
    assert main(["app", "--proyectos", *clientes, "--despacho", "Mi Despacho", "--salida", str(tmp_path / "o")]) == 0
    assert "2 cliente(s)" in capsys.readouterr().out
    assert main(["app", "--idioma", "en", "--proyectos", *clientes, "--despacho", "Mi Despacho", "--logo", str(tmp_path / "no.png"),
                 "--salida", str(tmp_path / "o2")]) == 2
