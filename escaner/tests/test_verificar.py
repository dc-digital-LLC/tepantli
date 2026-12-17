"""R20.2: `pqc-scan verificar CARPETA|ZIP`: integridad sin nosotros y sin red."""
import json
import shutil
import sys
import zipfile

import pytest

from _nombres import legal
from tepantli import verificar as V
from tepantli.cli import main
from tepantli.reportes import manifiesto as M


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "a.py").write_text("k = RSA.generate(2048)\n", encoding="utf-8")
    assert main(["codigo", str(tmp_path / "repo"), "--json", str(tmp_path / "r.json")]) in (0, 1)
    assert main(["app", "--resultados", str(tmp_path / "r.json"), "--historial", str(tmp_path / "h"),
                 "--salida", str(tmp_path / "out"), "--zip"]) == 0
    return tmp_path


def _copia(app, nombre):
    d = app / nombre
    shutil.copytree(app / "out", d)
    return d


def _zip(destino, miembros):
    with zipfile.ZipFile(destino, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in miembros.items():
            z.writestr(n, b)
    return destino


def _miembros(app):
    with zipfile.ZipFile(app / "out.zip") as z:
        return {n: z.read(n) for n in z.namelist()}


def test_comprobante_bueno_carpeta_y_zip(app, capsys):
    for ruta in (app / "out", app / "out.zip"):
        assert main(["verificar", str(ruta)]) == 0
        s = capsys.readouterr().out
        assert "Los archivos coinciden con el manifiesto" in s and "no prueba quién" in s and "firma" in s and "no es una certificación" in s
    assert main(["verificar", str(app / "out.zip"), "--idioma", "en"]) == 0
    e = capsys.readouterr().out
    assert "The files match the manifest" in e and "does not prove who" in e and "signature" in e and "Nobody changed" not in e


def test_un_byte_alterado(app, capsys):
    d = _copia(app, "alt")
    p = d / "index.html"
    b = bytearray(p.read_bytes())
    b[10] ^= 1
    p.write_bytes(bytes(b))
    assert main(["verificar", str(d)]) == 1
    s = capsys.readouterr().out
    assert "Este archivo cambió: index.html" in s and "Nadie lo cambió" not in s
    assert main(["verificar", str(d), "--idioma", "en"]) == 1
    assert "This file changed: index.html" in capsys.readouterr().out
    # lo mismo dentro de un zip
    m = _miembros(app)
    m["index.html"] = bytes(b)
    assert main(["verificar", str(_zip(app / "alt.zip", m))]) == 1
    assert "Este archivo cambió: index.html" in capsys.readouterr().out


def test_archivo_faltante(app, capsys):
    d = _copia(app, "falta")
    (d / "index.html").unlink()
    assert main(["verificar", str(d)]) == 1
    assert "Falta este archivo: index.html" in capsys.readouterr().out
    m = _miembros(app)
    del m["resumen-dueno.html"]
    assert main(["verificar", str(_zip(app / "f.zip", m)), "--idioma", "en"]) == 1
    assert "This file is missing: resumen-dueno.html" in capsys.readouterr().out


def test_archivo_extra(app, capsys):
    d = _copia(app, "extra")
    (d / "nuevo.txt").write_text("hola", encoding="utf-8")
    assert main(["verificar", str(d)]) == 1
    assert "Este archivo sobra (no está en el manifiesto): nuevo.txt" in capsys.readouterr().out
    m = _miembros(app)
    m["otro.txt"] = b"x"
    assert main(["verificar", str(_zip(app / "e.zip", m)), "--idioma", "en"]) == 1
    assert "This file is extra" in capsys.readouterr().out


def test_cambio_en_manifiesto_de_subcarpeta(app, capsys):
    d = _copia(app, "sub")
    (d / "eua" / "report.html").write_text("cambiado", encoding="utf-8")
    assert main(["verificar", str(d)]) == 1
    assert "Este archivo cambió: eua/report.html" in capsys.readouterr().out


def test_sin_manifiesto(app, capsys):
    d = _copia(app, "sinm")
    (d / M.NOMBRE).unlink()
    assert main(["verificar", str(d)]) == 1
    assert "No hay MANIFIESTO.sha256" in capsys.readouterr().out


def test_ruta_que_no_existe_o_no_es_zip(app, capsys):
    assert main(["verificar", str(app / "no-existe")]) == 1
    assert "No existe la ruta" in capsys.readouterr().out
    (app / "x.zip").write_bytes(b"no soy un zip")
    assert main(["verificar", str(app / "x.zip")]) == 1


@pytest.mark.parametrize("nombre", [
    "../fuera.txt", "/etc/passwd", "a/../../x", "C:/x",
    # zipfile en Windows cambia `\` por `/` al leer cada miembro: ahí un nombre con barra invertida no llega al producto
    pytest.param("a\\b.txt", marks=pytest.mark.skipif(sys.platform == "win32", reason="zipfile convierte `\\` en `/` en Windows; el nombre ya no es hostil (R33, O-039)")),
    "\\\\srv\\x"])
def test_zip_con_rutas_maliciosas(app, capsys, nombre):
    m = _miembros(app)
    m[nombre] = b"malo"
    z = _zip(app / "zs.zip", m)
    assert main(["verificar", str(z)]) == 1
    s = capsys.readouterr().out
    assert "no es seguro" in s and "Nadie lo cambió" not in s
    assert not (app.parent / "fuera.txt").exists()
    # y no se extrajo nada a disco
    assert not (app / "etc").exists()


def test_zip_con_nombres_repetidos(app, capsys):
    p = app / "dup.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(M.NOMBRE, b"# x\n")
        z.writestr("a.txt", b"1")
        with pytest.warns(UserWarning):
            z.writestr("a.txt", b"2")
    assert main(["verificar", str(p)]) == 1
    assert "repite nombres" in capsys.readouterr().out


def test_zip_enorme_se_corta_sin_leerlo_todo(app, capsys, monkeypatch):
    monkeypatch.setenv("PQC_VERIFICAR_MAX_MB", "1")
    m = _miembros(app)
    m["bomba.bin"] = b"\0" * (3 << 20)           # 3 MB que comprimen a casi nada
    z = _zip(app / "big.zip", m)
    assert z.stat().st_size < 200_000   # R44: el panel y el reporte traen ya la guía del dueño (el límite era de precondición, no de seguridad)
    assert main(["verificar", str(z)]) == 1
    s = capsys.readouterr().out
    assert "demasiado grande" in s and "bomba.bin" in s
    monkeypatch.setenv("PQC_VERIFICAR_MAX_MB", "100")
    monkeypatch.setenv("PQC_VERIFICAR_MAX_TOTAL_MB", "1")
    assert main(["verificar", str(z), "--idioma", "en"]) == 1
    assert "too large" in capsys.readouterr().out


def test_demasiados_archivos(app, capsys, monkeypatch):
    monkeypatch.setenv("PQC_VERIFICAR_MAX_ARCHIVOS", "3")
    assert main(["verificar", str(app / "out.zip")]) == 1
    assert "demasiado grande" in capsys.readouterr().out


def test_codigo_dentro_del_comprobante(app, capsys):
    m = _miembros(app)
    m["a.py"] = b"k = RSA.generate(2048)\n"
    # el manifiesto lo lista para que la huella coincida: igual se rechaza por traer código
    import hashlib
    linea = f"{hashlib.sha256(m['a.py']).hexdigest()}  a.py\n".encode()
    m[M.NOMBRE] += linea
    z = _zip(app / "cod.zip", m)
    assert main(["verificar", str(z)]) == 1
    assert "código, llaves o historial): a.py" in capsys.readouterr().out
    m2 = _miembros(app)
    m2["datos.json"] = b'{"fragmento": "RSA.generate(2048)"}'
    m2[M.NOMBRE] += f"{hashlib.sha256(m2['datos.json']).hexdigest()}  datos.json\n".encode()
    assert main(["verificar", str(_zip(app / "cod2.zip", m2))]) == 1
    assert "datos.json" in capsys.readouterr().out


def _con_datos(app, cambios_rd=None, cambios_cb=None):
    """zip con report-data/cbom modificados y el manifiesto al día (para probar solo las revisiones de datos)."""
    import hashlib
    m = _miembros(app)
    rd = json.loads(m["eua/report-data.json"])
    cb = json.loads(m["eua/cbom.cdx.json"])
    for k, v in (cambios_rd or {}).items():
        rd[k] = v
    if cambios_cb:
        cambios_cb(cb)
    m["eua/report-data.json"] = json.dumps(rd).encode()
    m["eua/cbom.cdx.json"] = json.dumps(cb).encode()
    for n in ("eua/report-data.json", "eua/cbom.cdx.json"):
        for nom in (M.NOMBRE, "eua/" + M.NOMBRE):
            lineas = m[nom].decode().splitlines()
            rel = n if nom == M.NOMBRE else n[4:]
            m[nom] = ("\n".join(l if not l.endswith("  " + rel) else f"{hashlib.sha256(m[n]).hexdigest()}  {rel}" for l in lineas) + "\n").encode()
    m[M.NOMBRE] = ("\n".join(l if not l.endswith("  eua/" + M.NOMBRE) else f"{hashlib.sha256(m['eua/' + M.NOMBRE]).hexdigest()}  eua/{M.NOMBRE}"
                             for l in m[M.NOMBRE].decode().splitlines()) + "\n").encode()
    return _zip(app / "datos.zip", m)


def test_datos_coherentes_pasan(app):
    assert V.comprobar(_con_datos(app))["ok"]


def test_fecha_en_el_futuro_y_desordenada(app):
    r = V.comprobar(_con_datos(app, {"scan_date": "2099-01-01T00:00:00+00:00"}))
    assert not r["ok"] and any("futuro" in x for x in r["incoherencias"])
    r = V.comprobar(_con_datos(app, {"scan_date": "2026-12-12T00:00:00+00:00", "report_date": "2026-01-01"}))
    assert not r["ok"] and any("posterior" in x for x in r["incoherencias"])
    r = V.comprobar(_con_datos(app, {"scan_date": "ayer"}), "en")
    assert not r["ok"] and any("cannot be understood" in x for x in r["incoherencias"])


def test_version_distinta_entre_archivos_falla_y_de_otro_escaner_solo_avisa(app):
    r = V.comprobar(_con_datos(app, {"generator": {"tool": "pqc-scan", "version": "9.9.9", "command": "x"}}))
    assert not r["ok"] and any("versión del escáner no es la misma" in x for x in r["incoherencias"])

    def cb(c):
        c["metadata"]["tools"]["components"][0]["version"] = "9.9.9"
    r = V.comprobar(_con_datos(app, {"generator": {"tool": "pqc-scan", "version": "9.9.9", "command": "x"}}, cb))
    assert r["ok"] and any("9.9.9" in a for a in r["avisos"])


def test_regla_desconocida_avisa(app):
    m = _miembros(app)
    rd = json.loads(m["eua/report-data.json"])
    rd["findings"] = [{"regla": "PQC-XXX-999"}]
    r = V.comprobar(_con_datos(app, {"findings": rd["findings"]}))
    assert any("PQC-XXX-999" in a for a in r["avisos"])


def test_json_roto_en_los_datos(app):
    import hashlib
    m = _miembros(app)
    m["eua/report-data.json"] = b"{no es json"
    for nom, rel in ((M.NOMBRE, "eua/report-data.json"), ("eua/" + M.NOMBRE, "report-data.json")):
        m[nom] = ("\n".join(l if not l.endswith("  " + rel) else f"{hashlib.sha256(m['eua/report-data.json']).hexdigest()}  {rel}"
                            for l in m[nom].decode().splitlines()) + "\n").encode()
    m[M.NOMBRE] = ("\n".join(l if not l.endswith("  eua/" + M.NOMBRE) else f"{hashlib.sha256(m['eua/' + M.NOMBRE]).hexdigest()}  eua/{M.NOMBRE}"
                             for l in m[M.NOMBRE].decode().splitlines()) + "\n").encode()
    r = V.comprobar(_zip(app / "roto.zip", m))
    assert not r["ok"] and any("JSON" in x for x in r["incoherencias"])


def test_json_y_nunca_la_palabra_certificado(app, capsys):
    assert main(["verificar", str(app / "out.zip"), "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["ok"] is True and d["cambiados"] == [] and d["mensajes"]
    for ruta in (app / "out.zip", app / "no-existe"):
        for idioma in ("es", "en"):
            texto = "\n".join(V.mensajes(V.comprobar(ruta, idioma), idioma)).lower()
            assert "certificado" not in texto and "certified" not in texto and "guarantee of legal compliance" in texto or "garantía de cumplimiento legal" in texto
    for idioma in ("es", "en"):
        for k, v in V.T[idioma].items():
            assert "certificado" not in v.lower() and "certified" not in v.lower() and "cumple" not in v.lower()


def test_no_escribe_ni_extrae_nada(app):
    antes = sorted(p.relative_to(app).as_posix() for p in app.rglob("*"))
    main(["verificar", str(app / "out.zip")])
    main(["verificar", str(app / "out")])
    assert antes == sorted(p.relative_to(app).as_posix() for p in app.rglob("*"))


# ------------------------------------------------------------------ herramienta MCP `verificar` (solo lectura)
def test_mcp_verificar_bueno_alterado_y_fuera_de_la_raiz(app):
    from tepantli.mcp.herramientas import Conector, DEFINICIONES
    d = next(x for x in DEFINICIONES if x["name"] == "verificar")
    assert d["inputSchema"]["required"] == ["ruta"]
    k = Conector(app)
    r, err = k.llamar("verificar", {"ruta": "out.zip"})
    assert not err and r["ok"] is True and r["total_cambiados"] == 0 and "Los archivos coinciden con el manifiesto" in "\n".join(r["mensajes"])
    assert "aviso_datos" in r
    d2 = _copia(app, "alt")
    (d2 / "index.html").write_bytes(b"cambiado")
    (d2 / legal("raro\nnombre.txt")).write_text("x", encoding="utf-8")
    r, err = k.llamar("verificar", {"ruta": "alt", "idioma": "en"})
    assert not err and r["ok"] is False and r["cambiados"] == ["index.html"]
    assert all("\n" not in x for x in r["sobran"] + r["mensajes"])
    r, err = k.llamar("verificar", {"ruta": "../fuera"})
    assert err
    r, err = k.llamar("verificar", {})
    assert err
    antes = sorted(p.relative_to(app).as_posix() for p in app.rglob("*"))
    k.llamar("verificar", {"ruta": "out.zip"})
    assert antes == sorted(p.relative_to(app).as_posix() for p in app.rglob("*"))


# ------------------------------------------------------------------ R20.8: versión del catálogo de reglas
def test_la_huella_del_catalogo_es_estable_y_se_escribe_en_los_archivos(app):
    from tepantli.reportes import version_reglas as VR
    h = VR.huella()
    assert len(h) == 64 and h == VR.huella()
    import subprocess, sys
    otra = subprocess.run([sys.executable, "-c", "from tepantli.reportes import version_reglas as v; print(v.huella())"],
                          capture_output=True, text=True, encoding="utf-8", check=True, env={**__import__("os").environ, "PYTHONHASHSEED": "7", "PYTHONPATH": str(__import__("pathlib").Path(V.__file__).parents[1])}).stdout.strip()
    assert otra == h                      # no depende del orden de hash ni de la corrida
    m = _miembros(app)
    rd = json.loads(m["eua/report-data.json"])
    assert rd["rules_catalog"] == {"scanner_version": VR.VERSION, "catalog_sha256": h, "rules": VR.cantidad()}
    cb = json.loads(m["eua/cbom.cdx.json"])
    assert VR.de_propiedad(cb["metadata"]["properties"]) == h
    assert {"name": "pqc-scan:catalogo", "value": f"{VR.VERSION}:{h}"} in cb["metadata"]["properties"]


def test_el_zip_sigue_siendo_reproducible_con_la_huella(app):
    a = (app / "out.zip").read_bytes()
    M.escribir_zip(app / "out", app / "otra.zip")
    assert (app / "otra.zip").read_bytes() == a


def test_mismas_reglas(app, capsys):
    assert main(["verificar", str(app / "out.zip")]) == 0
    assert "Mismas reglas" in capsys.readouterr().out
    assert main(["verificar", str(app / "out"), "--idioma", "en"]) == 0
    assert "Same rules" in capsys.readouterr().out
    assert V.comprobar(app / "out.zip")["reglas"] == "iguales"


def test_otras_reglas_avisa_y_no_falla(app, capsys):
    r = V.comprobar(_con_datos(app, {"rules_catalog": {"scanner_version": "0.1.0", "catalog_sha256": "0" * 64, "rules": 1}}))
    # el CBOM sigue diciendo la huella buena: eso ES una incoherencia entre archivos
    assert not r["ok"] and any("catálogos de reglas distintos" in x for x in r["incoherencias"])

    def cb(c):
        c["metadata"]["properties"] = [{"name": "pqc-scan:catalogo", "value": "0.1.0:" + "0" * 64}]
    z = _con_datos(app, {"rules_catalog": {"scanner_version": "0.1.0", "catalog_sha256": "0" * 64, "rules": 1}}, cb)
    r = V.comprobar(z)
    assert r["ok"] and r["reglas"] == "distintas" and any("otras reglas" in a for a in r["avisos"])
    assert main(["verificar", str(z)]) == 0
    assert "se revisó con otras reglas" in capsys.readouterr().out
    assert main(["verificar", str(z), "--idioma", "en"]) == 0
    assert "checked with other rules" in capsys.readouterr().out


def test_comprobante_viejo_sin_huella_avisa(app, capsys):
    def cb(c):
        c["metadata"].pop("properties", None)
    m = _con_datos(app, None, cb)
    # quita también la huella de report-data
    import hashlib
    mm = {}
    with zipfile.ZipFile(m) as z:
        mm = {n: z.read(n) for n in z.namelist()}
    rd = json.loads(mm["eua/report-data.json"])
    rd.pop("rules_catalog")
    mm["eua/report-data.json"] = json.dumps(rd).encode()
    for nom, rel in ((M.NOMBRE, "eua/report-data.json"), ("eua/" + M.NOMBRE, "report-data.json")):
        mm[nom] = ("\n".join(l if not l.endswith("  " + rel) else f"{hashlib.sha256(mm['eua/report-data.json']).hexdigest()}  {rel}"
                             for l in mm[nom].decode().splitlines()) + "\n").encode()
    mm[M.NOMBRE] = ("\n".join(l if not l.endswith("  eua/" + M.NOMBRE) else f"{hashlib.sha256(mm['eua/' + M.NOMBRE]).hexdigest()}  eua/{M.NOMBRE}"
                              for l in mm[M.NOMBRE].decode().splitlines()) + "\n").encode()
    z = _zip(app / "viejo.zip", mm)
    r = V.comprobar(z)
    assert r["ok"] and r["reglas"] == "falta" and any("anterior a R20.8" in a for a in r["avisos"])
    assert main(["verificar", str(z)]) == 0


def test_clienteprueba_eua_guardado_coincide_con_las_reglas_instaladas():
    import pathlib
    c = pathlib.Path(__file__).resolve().parents[2] / "pruebas" / "clienteprueba" / "eua"
    r = V.comprobar(c)
    assert r["reglas"] == "iguales" and not r["cambiados"] and not r["faltan"] and not r["incoherencias"]


def test_la_prueba_de_reverificar_trae_el_catalogo(app):
    from tepantli.mcp.herramientas import Conector
    from tepantli.reportes import version_reglas as VR
    k = Conector(app)
    k.llamar("escanear", {"ruta": "repo"})
    r, err = k.llamar("reverificar", {"ruta": "repo"})
    assert not err
    texto = json.dumps(r)
    assert VR.huella() in texto
def test_zip_con_crc_roto_da_error_y_salida_1_sin_traceback(tmp_path, capsys):
    import hashlib
    import zipfile
    from tepantli import cli
    from tepantli.reportes import manifiesto as m
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr(m.NOMBRE, hashlib.sha256(b"hola").hexdigest() + "  x.txt\n")
        f.writestr("x.txt", b"hola")
    b = bytearray(z.read_bytes())
    b[b.find(b"hola")] = ord("H")
    z.write_bytes(bytes(b))
    assert cli.main(["verificar", str(z)]) == 1
    assert "no es seguro" in capsys.readouterr().out


def test_el_ejemplo_de_clienteprueba_sale_bien_en_verificar(capsys):
    """El comprobante de ejemplo de este repo (pruebas/clienteprueba/eua) debe verificarse: «Nadie lo cambió» y salida 0.
    Su plan de entrada vive en pruebas/clienteprueba/plan.json (fuera de la carpeta, que solo trae lo que el generador escribe)."""
    import pathlib
    from tepantli import cli
    raiz = pathlib.Path(__file__).resolve().parents[2] / "pruebas" / "clienteprueba"
    assert not (raiz / "eua" / "plan.json").exists() and (raiz / "plan.json").is_file()
    assert cli.main(["verificar", str(raiz / "eua")]) == 0
    assert "Los archivos coinciden con el manifiesto" in capsys.readouterr().out


def test_s06_cambiar_archivo_y_recalcular_su_linea_no_dice_nadie_lo_cambio(app, capsys):
    """S-06: quien tiene la carpeta cambia un archivo y recalcula su línea del manifiesto; verificar coincide,
    pero ya no afirma «Nadie lo cambió» y avisa que no prueba quién lo hizo (hace falta una firma)."""
    import hashlib
    d = _copia(app, "s06")
    p = d / "index.html"
    p.write_bytes(p.read_bytes() + b"\n<!-- editado -->\n")
    man = d / M.NOMBRE
    nuevo = hashlib.sha256(p.read_bytes()).hexdigest()
    lineas = []
    for ln in man.read_text(encoding="utf-8").splitlines():
        if ln.endswith("  index.html"):
            ln = f"{nuevo}  index.html"
        lineas.append(ln)
    man.write_text("\n".join(lineas) + "\n", encoding="utf-8")
    assert main(["verificar", str(d)]) == 0   # coincide: el manifiesto solo prueba coincidencia
    s = capsys.readouterr().out
    assert "Nadie lo cambió" not in s
    assert "no prueba quién lo hizo" in s and "firma" in s
    assert main(["verificar", str(d), "--idioma", "en"]) == 0
    e = capsys.readouterr().out
    assert "Nobody changed" not in e and "does not prove who made it" in e and "signature" in e


# ---- R30.1: huella del propio MANIFIESTO.sha256 (S-06), para compararla por otro medio
def _sha(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def test_r30_huella_correcta_es_en_y_json(app, capsys):
    esperada = _sha((app / "out" / M.NOMBRE).read_bytes())
    for ruta in (app / "out", app / "out.zip"):
        assert main(["verificar", str(ruta)]) == 0
        s = capsys.readouterr().out
        assert f"Huella del manifiesto: sha256:{esperada}" in s and "por otro medio" in s
        assert main(["verificar", str(ruta), "--idioma", "en"]) == 0
        e = capsys.readouterr().out
        assert f"Manifest fingerprint: sha256:{esperada}" in e and "another channel" in e
        assert main(["verificar-manifiesto", str(ruta)]) == 0
        assert f"sha256:{esperada}" in capsys.readouterr().out
        assert main(["--idioma", "en", "verificar-manifiesto", str(ruta)]) == 0
        assert f"Manifest fingerprint: sha256:{esperada}" in capsys.readouterr().out
    assert main(["verificar", str(app / "out"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["huella_manifiesto"] == esperada


def test_r30_huella_cambia_si_cambia_el_manifiesto(app):
    d = _copia(app, "copia")
    antes = V.comprobar(d)["huella_manifiesto"]
    (d / M.NOMBRE).write_text((d / M.NOMBRE).read_text(encoding="utf-8") + "\n", encoding="utf-8")
    despues = V.comprobar(d)["huella_manifiesto"]
    assert antes and despues and antes != despues
    assert despues == _sha((d / M.NOMBRE).read_bytes())


def test_r30_mcp_verificar_devuelve_la_huella(app):
    from tepantli.mcp.herramientas import Conector
    esperada = _sha((app / "out" / M.NOMBRE).read_bytes())
    k = Conector(app)
    for ruta in ("out", "out.zip"):
        r, err = k.llamar("verificar", {"ruta": ruta, "idioma": "en"})
        assert not err and r["huella_manifiesto"] == esperada
        assert f"sha256:{esperada}" in "\n".join(r["mensajes"])
