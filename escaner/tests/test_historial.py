import json

from tepantli.cli import main
from tepantli.historial import cargar, guardar, por_mes
from tepantli.historial.panel import generar
from tepantli.modelo import Hallazgo, Resultado


def _resultado(tmp_path, fecha, rojos, amarillos, nombre):
    hs = [Hallazgo("PQC-RSA-001", "rojo", "codigo", "RSA-2048", "Usa RSA.", "Cambia a ML-KEM.",
                   archivo="app.py", linea=i + 1) for i in range(rojos)]
    hs += [Hallazgo("PQC-TLS-012", "amarillo", "tls", "TLS 1.2", "Sin híbrido.", "Activa X25519MLKEM768.",
                    objetivo="ejemplo.mx:443") for _ in range(amarillos)]
    r = Resultado("codigo", "/repo", hs, fecha=fecha)
    p = tmp_path / nombre
    p.write_text(r.a_json(), encoding="utf-8")
    return p


def test_riesgo_baja_mes_a_mes(tmp_path):
    carpeta = tmp_path / "hist"
    guardar(_resultado(tmp_path, "2026-10-05T10:00:00+00:00", 5, 2, "a.json"), carpeta)
    guardar(_resultado(tmp_path, "2026-11-05T10:00:00+00:00", 3, 1, "b.json"), carpeta)
    guardar(_resultado(tmp_path, "2026-11-20T10:00:00+00:00", 2, 1, "c.json"), carpeta)  # último de nov
    guardar(_resultado(tmp_path, "2026-12-05T10:00:00+00:00", 0, 1, "d.json"), carpeta)
    meses = por_mes(cargar(carpeta))
    assert [m["mes"] for m in meses] == ["2026-10", "2026-11", "2026-12"]
    assert [m["riesgo"] for m in meses] == [17, 7, 1]


def test_panel_html(tmp_path):
    carpeta = tmp_path / "hist"
    guardar(_resultado(tmp_path, "2026-11-05T10:00:00+00:00", 1, 0, "a.json"), carpeta)
    html = generar(cargar(carpeta))
    assert "<svg" in html and "RSA-2048" in html and "Cambia a ML-KEM." in html
    assert "certificación" in html  # aviso de que NO es certificación
    assert "http://" not in html and "https://" not in html  # no carga nada de internet


def test_cli_panel(tmp_path):
    carpeta = tmp_path / "hist"
    res = _resultado(tmp_path, "2026-12-01T10:00:00+00:00", 1, 0, "a.json")
    assert main(["historial", "guardar", str(res), "--carpeta", str(carpeta)]) == 0
    salida = tmp_path / "panel.html"
    assert main(["panel", "--carpeta", str(carpeta), "--salida", str(salida)]) == 0
    assert salida.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_rechaza_archivo_ajeno(tmp_path):
    p = tmp_path / "otro.json"
    p.write_text(json.dumps({"hola": 1}))
    try:
        guardar(p, tmp_path / "hist")
    except ValueError:
        return
    raise AssertionError("debió rechazar un JSON que no es de pqc-scan")


# ---- R29 (S-08): el historial que trae el repo no es confiable ----
def _esc(objetivo, fecha, tipo="codigo"):
    return {"herramienta": "pqc-scan", "tipo": tipo, "objetivo": str(objetivo), "fecha": fecha,
            "hallazgos": [], "resumen": {"rojo": 0, "amarillo": 0, "verde": 0}}


def test_s08_fecha_2999_enlace_y_objetivo_ajeno(tmp_path, capsys):
    import json, os
    from tepantli import historial as H
    repo, otro = tmp_path / "repo", tmp_path / "otro"
    hist = repo / ".pqc" / "historial"
    hist.mkdir(parents=True); otro.mkdir()
    (hist / "a-2999.json").write_text(json.dumps(_esc(repo, "2999-12-31T00:00:00")))
    (hist / "b-ajeno.json").write_text(json.dumps(_esc(otro, "2026-01-01T00:00:00")))
    (hist / "c-bueno.json").write_text(json.dumps(_esc(repo, "2026-01-02T00:00:00")))
    real = tmp_path / "real.json"
    real.write_text(json.dumps(_esc(repo, "2026-01-03T00:00:00")))
    os.symlink(real, hist / "d-enlace.json")
    r = H.cargar(hist)
    assert [e["fecha"] for e in r] == ["2026-01-02T00:00:00"]
    err = capsys.readouterr().err
    assert "fecha futura" in err and "future date" in err
    assert "rechazo este resultado" in err and "not this working folder" in err
    assert "enlaces" in err and "links" in err


def test_s08_carpeta_enlace_se_ignora_con_aviso(tmp_path, capsys):
    import json, os
    from tepantli import historial as H
    real = tmp_path / "real"; real.mkdir()
    (real / "x.json").write_text(json.dumps(_esc(tmp_path, "2026-01-01T00:00:00")))
    (tmp_path / ".pqc").mkdir()
    os.symlink(real, tmp_path / ".pqc" / "historial")
    assert H.cargar(tmp_path / ".pqc" / "historial") == []
    assert "enlace" in capsys.readouterr().err


def test_s08_tolerancia_de_minutos():
    import datetime as dt
    from tepantli import historial as H
    ahora = dt.datetime.now()
    assert not H._es_futura((ahora + dt.timedelta(minutes=3)).isoformat())
    assert H._es_futura((ahora + dt.timedelta(minutes=30)).isoformat())


def test_s08_aviso_si_pqc_esta_en_git_sin_gitignore(tmp_path, capsys):
    import json
    from tepantli import historial as H
    hist = tmp_path / ".pqc" / "historial"
    hist.mkdir(parents=True); (tmp_path / ".git").mkdir()
    (hist / "a.json").write_text(json.dumps(_esc(tmp_path, "2026-01-01T00:00:00")))
    H.cargar(hist)
    assert "otra parte" in capsys.readouterr().err
    (tmp_path / ".gitignore").write_text("# x\n.pqc/\n")
    H.cargar(hist)
    assert "otra parte" not in capsys.readouterr().err


def _app_con_historial(tmp_path, idioma, malo):
    import json
    from tepantli.cli import main
    hist = tmp_path / ".pqc" / "historial"
    hist.mkdir(parents=True)
    (hist / "a.json").write_text(json.dumps(_esc(tmp_path, "2026-01-01T00:00:00")))
    if malo:
        (tmp_path / ".git").mkdir()
        (hist / "b.json").write_text(json.dumps(_esc(tmp_path, "2999-01-01T00:00:00")))
    salida = tmp_path / f"out-{idioma}"
    assert main(["app", "--historial", str(hist), "--salida", str(salida), "--idioma", idioma]) == 0
    return salida


def test_r30_panel_muestra_franja_de_historial(tmp_path):
    for idioma, frase_ign, frase_git in (("es", "Parte del historial se ignoró (1 escaneos)", "revisa que `.pqc/` esté en `.gitignore`"),
                                         ("en", "Part of the history was ignored (1 scans)", "check that `.pqc/` is in `.gitignore`")):
        s = _app_con_historial(tmp_path / idioma, idioma, True) if (tmp_path / idioma).mkdir() is None else None
        for pagina in ("index.html", "carta-junta.html" if idioma == "es" else "board-letter.html"):
            f = s / pagina
            h = f.read_text(encoding="utf-8")
            assert "aviso-historial" in h and frase_ign in h and frase_git in h, (idioma, pagina)
        assert "<script" not in (s / "index.html").read_text(encoding="utf-8").split("aviso-historial")[1].split("</section>")[0]


def test_r30_sin_problemas_no_hay_franja(tmp_path):
    for idioma in ("es", "en"):
        (tmp_path / idioma).mkdir()
        s = _app_con_historial(tmp_path / idioma, idioma, False)
        assert 'class="aviso-historial"' not in (s / "index.html").read_text(encoding="utf-8")


def _repo_con_ajeno(tmp_path):
    import json
    repo, otro = tmp_path / "repo", tmp_path / "carpeta-ajena-secreta"
    hist = repo / ".pqc" / "historial"
    hist.mkdir(parents=True); otro.mkdir()
    (hist / "a.json").write_text(json.dumps(_esc(repo, "2026-01-01T00:00:00")))
    (hist / "b.json").write_text(json.dumps(_esc(otro, "2026-02-01T00:00:00")))
    return repo, hist, otro


def test_r31_objetivo_ajeno_se_cuenta_y_la_franja_lo_muestra(tmp_path):
    from tepantli import historial as H
    repo, hist, otro = _repo_con_ajeno(tmp_path)
    avisos = {}
    assert len(H.cargar(hist, avisos=avisos)) == 1
    assert avisos["ignorados"] == 1
    from tepantli.historial.panel import franja_historial
    for idioma, frase in (("es", "Parte del historial se ignoró (1 escaneos)"), ("en", "Part of the history was ignored (1 scans)")):
        f = franja_historial(avisos, idioma)
        assert frase in f and str(otro) not in f and str(repo) not in f


def test_r31_panel_suelto_muestra_franja_y_sin_problemas_no(tmp_path):
    import json
    from tepantli.cli import main
    repo, hist, otro = _repo_con_ajeno(tmp_path)
    for idioma, frase in (("es", "Parte del historial se ignoró (1 escaneos)"), ("en", "Part of the history was ignored (1 scans)")):
        salida = tmp_path / f"panel-{idioma}.html"
        assert main(["panel", "--carpeta", str(hist), "--salida", str(salida), "--idioma", idioma]) == 0
        h = salida.read_text(encoding="utf-8")
        assert 'class="aviso-historial"' in h and frase in h and 'role="note"' in h
        franja = h.split('class="aviso-historial"')[1].split("</section>")[0]
        assert str(otro) not in h and str(repo) not in franja and "<script" not in franja
    (hist / "b.json").unlink()
    salida = tmp_path / "limpio.html"
    assert main(["panel", "--carpeta", str(hist), "--salida", str(salida)]) == 0
    assert 'class="aviso-historial"' not in salida.read_text(encoding="utf-8")


def test_r31_app_con_objetivo_ajeno_y_ruta_de_empresa(tmp_path, monkeypatch):
    from tepantli.cli import main
    repo, hist, otro = _repo_con_ajeno(tmp_path)
    s = tmp_path / "app1"
    assert main(["app", "--historial", str(hist), "--salida", str(s)]) == 0
    h = (s / "index.html").read_text(encoding="utf-8")
    assert "aviso-historial" in h and "Parte del historial se ignoró (1 escaneos)" in h and str(otro) not in h
    # ruta de empresa: el proyecto con historial dudoso muestra su franja en su detalle
    monkeypatch.chdir(tmp_path)
    for idioma, frase in (("es", "Parte del historial se ignoró (1 escaneos)"), ("en", "Part of the history was ignored (1 scans)")):
        e = tmp_path / f"emp-{idioma}"
        assert main(["app", "--idioma", idioma, "--salida", str(e), "--proyectos", f"Tienda={repo}"]) == 0
        det = (e / "tienda" / "index.html").read_text(encoding="utf-8")
        assert "aviso-historial" in det and frase in det, idioma
        assert str(otro) not in det and str(otro) not in (e / "index.html").read_text(encoding="utf-8")
