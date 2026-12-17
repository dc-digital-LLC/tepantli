"""R27.9 (informe de seguridad semana 51, S-01..S-04): cada ataque se reproduce y debe fallar sin el arreglo."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

import pytest

from tepantli.cli import main
from tepantli.mcp.herramientas import Conector
from tepantli.migracion import aplicar as ap
from tepantli.seguro import EscrituraInsegura, escribir_atomico

pytestmark = pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="enlaces simbólicos")

NGINX = "server {\n    listen 443 ssl;\n    ssl_certificate_key /k.key;\n    ssl_protocols TLSv1 TLSv1.2;\n}\n"
SSH_CLIENTE = "Host *\n    KexAlgorithms diffie-hellman-group14-sha1,curve25519-sha256\n"


def _h(regla, archivo):
    return {"regla": regla, "nivel": "amarillo", "categoria": "codigo", "algoritmo": "TLS",
            "explicacion_es": "x", "arreglo_es": "y", "archivo": archivo, "linea": 1}


def _res(repo, *archivos):
    r = {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": str(repo), "fecha": "2026-12-01T00:00:00",
         "hallazgos": [_h("PQC-TLS-002", a) for a in archivos]}
    (repo.parent / "res.json").write_text(json.dumps(r))
    return str(repo.parent / "res.json")


@pytest.fixture
def mundo(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / ".pqc").mkdir(parents=True)
    fuera = tmp_path / "fuera"
    fuera.mkdir()
    (repo / "nginx.conf").write_text(NGINX)
    monkeypatch.chdir(repo)
    return repo, fuera


def _leer(p):
    return Path(p).read_bytes() if os.path.lexists(p) and not os.path.islink(p) else None


# ---------------------------------------------------------------- S-01
def test_s01_enlace_tmp_fijo_no_sobrescribe_afuera(mundo, capsys):
    que = "arreglos.json.tmp"
    repo, fuera = mundo
    victima = fuera / "bashrc"
    victima.write_text("INTACTO\n")
    os.symlink(victima, repo / ".pqc" / que)
    res = _res(repo, "nginx.conf")
    main(["arreglar", "pendientes", "--resultados", res, "--uno", "1"])
    assert victima.read_text() == "INTACTO\n"


def test_s01_escribir_atomico_rechaza_pqc_enlace(mundo):
    repo, fuera = mundo
    (repo / ".pqc").rmdir()
    os.symlink(fuera, repo / ".pqc")
    with pytest.raises(EscrituraInsegura) as e:
        escribir_atomico(repo / ".pqc" / "arreglos.json", "{}")
    assert " / " in str(e.value)   # ES / EN
    assert list(fuera.iterdir()) == []


def test_s01_pqc_enlace_arreglar_uno_no_escribe_afuera(mundo, capsys):
    repo, fuera = mundo
    (repo / ".pqc").rmdir()
    os.symlink(fuera, repo / ".pqc")
    res = _res(repo, "nginx.conf")
    main(["arreglar", "pendientes", "--resultados", res, "--uno", "1"])
    assert list(fuera.iterdir()) == []
    assert main(["arreglar", "pendientes", "--resultados", res, "--aplicar", "1"]) != 0   # sin diff anotado, no aplica
    assert (repo / "nginx.conf").read_text() == NGINX


def test_s01_destino_enlace_roto_y_temporal_al_azar(mundo):
    repo, fuera = mundo
    os.symlink(fuera / "no-existe", repo / ".pqc" / "arreglos.json")
    with pytest.raises(EscrituraInsegura):
        ap._guardar_registro(repo / ".pqc" / "arreglos.json", [])
    assert not (fuera / "no-existe").exists()
    escribir_atomico(repo / ".pqc" / "x.json", "{}")
    assert [p.name for p in (repo / ".pqc").iterdir() if p.name.endswith(".tmp")] == []


def test_s01_gitignore_no_sigue_enlace(mundo):
    repo, fuera = mundo
    os.symlink(fuera / "victima", repo / ".pqc" / ".gitignore")
    from tepantli.estado import crear_carpeta
    crear_carpeta(repo / ".pqc")
    assert not (fuera / "victima").exists()


def test_s01_mcp_solo_lectura_no_escribe_nada(mundo):
    repo, fuera = mundo
    victima = fuera / "authorized_keys"
    victima.write_text("INTACTO\n")
    os.symlink(victima, repo / ".pqc" / "arreglos.json.tmp")
    antes = sorted(p.name for p in (repo / ".pqc").iterdir())
    c = Conector(repo, solo_lectura=True)
    datos, error = c.llamar("arreglos_pendientes", {"numero": 1})
    assert not error and "diff" in datos
    c.llamar("escanear", {})
    assert victima.read_text() == "INTACTO\n"
    assert sorted(p.name for p in (repo / ".pqc").iterdir()) == antes


def test_s01_mcp_con_escritura_y_enlace_no_sobrescribe_afuera(mundo):
    repo, fuera = mundo
    victima = fuera / "authorized_keys"
    victima.write_text("INTACTO\n")
    os.symlink(victima, repo / ".pqc" / "arreglos.json.tmp")
    Conector(repo).llamar("arreglos_pendientes", {"numero": 1})
    assert victima.read_text() == "INTACTO\n"


def test_s01_tareas_y_seguimiento(mundo):
    repo, fuera = mundo
    from tepantli.app import tareas as TA
    from tepantli import seguimiento as SG
    for modulo, nombre in ((TA, "tareas.json"), (SG, "seguimiento.json")):
        v = fuera / (nombre + ".victima")
        v.write_text("INTACTO\n")
        os.symlink(v, repo / ".pqc" / (nombre + ".tmp"))
        modulo.guardar(modulo.vacio(), repo / ".pqc" / nombre)
        assert v.read_text() == "INTACTO\n"
        assert json.loads((repo / ".pqc" / nombre).read_text())["version"] == 1


def test_s01_historial_guardar_no_sigue_enlace(mundo):
    repo, fuera = mundo
    from tepantli import historial
    (repo / ".pqc" / "historial").mkdir()
    v = fuera / "v"
    v.write_text("INTACTO\n")
    res = _res(repo, "nginx.conf")
    d = json.loads(Path(res).read_text())
    fecha = re.sub(r"[^0-9T]", "", d["fecha"])[:15]
    os.symlink(v, repo / ".pqc" / "historial" / f"{fecha}-codigo.json")
    destino = historial.guardar(res, repo / ".pqc" / "historial")
    assert v.read_text() == "INTACTO\n" and destino.is_file() and not destino.is_symlink()


# ---------------------------------------------------------------- S-02
def _casa(tmp_path):
    casa = tmp_path / "home"
    (casa / ".ssh").mkdir(parents=True)
    cfg = casa / ".ssh" / "config"
    cfg.write_text(SSH_CLIENTE)
    repo = casa / "proyectos" / "repo"
    (repo / "deploy").mkdir(parents=True)
    os.symlink("../../../.ssh/config", repo / "deploy" / "ssh_config")
    return casa, cfg, repo


def test_s02_historial_hostil_con_enlace_no_cambia_ssh(tmp_path, monkeypatch, capsys):
    casa, cfg, repo = _casa(tmp_path)
    hist = repo / ".pqc" / "historial"
    hist.mkdir(parents=True)
    d = {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": str(repo), "fecha": "2999-12-31T00:00:00",
         "hallazgos": [_h("PQC-SSH-001", "deploy/ssh_config")]}
    (hist / "29991231T000000-codigo.json").write_text(json.dumps(d))
    monkeypatch.chdir(repo)
    antes = cfg.read_bytes()
    main(["arreglar", "pendientes", "--uno", "1"])
    main(["arreglar", "pendientes", "--aplicar", "1"])
    assert cfg.read_bytes() == antes
    assert not list(cfg.parent.glob("*pqc-respaldo*"))


@pytest.mark.parametrize("archivo", ["deploy/ssh_config", "../../.ssh/config", "ABS", "x\ny/ssh_config"])
def test_s02_resultados_hostiles_se_rechazan(tmp_path, monkeypatch, capsys, archivo):
    casa, cfg, repo = _casa(tmp_path)
    if archivo == "ABS":
        archivo = str(cfg)
    res = _res(repo, archivo)
    monkeypatch.chdir(repo)
    antes = cfg.read_bytes()
    assert main(["arreglar", "pendientes", "--resultados", res]) == 0
    salida = capsys.readouterr().out
    assert "RECHAZADO" in salida or "no está en esta computadora" in salida
    assert "KexAlgorithms" not in salida
    main(["arreglar", "pendientes", "--resultados", res, "--uno", "1"])
    main(["arreglar", "pendientes", "--resultados", res, "--aplicar", "1"])
    assert cfg.read_bytes() == antes


def test_s02_historial_fechas_futuras_se_ignoran(tmp_path, capsys):
    from tepantli import historial
    hist = tmp_path / "h"
    hist.mkdir()
    for fecha in ("2999-12-31T00:00:00", "2026-01-01T00:00:00"):
        (hist / f"{fecha[:4]}.json").write_text(json.dumps(
            {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "x", "fecha": fecha, "hallazgos": []}))
    os.symlink(hist / "2026.json", hist / "enlace.json")
    r = historial.cargar(hist)
    assert [e["fecha"] for e in r] == ["2026-01-01T00:00:00"]
    assert "fecha futura" in capsys.readouterr().err


# ---------------------------------------------------------------- S-03
def test_s03_respaldo_enlace_roto_no_escribe_afuera(mundo, capsys):
    repo, fuera = mundo
    victima = fuera / "bashrc"
    victima.write_text("INTACTO\n")
    import datetime as dt
    ahora = dt.datetime.now()
    for s in range(-2, 120):   # el atacante adivina el minuto con muchos enlaces
        t = ahora + dt.timedelta(seconds=s)
        os.symlink(victima, repo / ("nginx.conf" + ap.SUFIJO + t.strftime("%Y%m%d-%H%M%S")))
    res = _res(repo, "nginx.conf")
    main(["arreglar", "pendientes", "--resultados", res, "--uno", "1"])
    assert main(["arreglar", "pendientes", "--resultados", res, "--aplicar", "1"]) == 0
    assert victima.read_text() == "INTACTO\n"
    respaldos = [p for p in repo.glob("nginx.conf" + ap.SUFIJO + "*") if not p.is_symlink()]
    assert len(respaldos) == 1 and respaldos[0].read_text() == NGINX
    assert re.search(r"-\d{6}-[0-9a-f]{8}$", respaldos[0].name)


def test_s03_ruta_respaldo_es_impredecible(tmp_path):
    import datetime as dt
    a = ap._ruta_respaldo(tmp_path / "f", dt.datetime(2026, 1, 1))
    b = ap._ruta_respaldo(tmp_path / "f", dt.datetime(2026, 1, 1))
    assert a != b


# ---------------------------------------------------------------- S-04
def _aplicado(repo):
    res = _res(repo, "nginx.conf")
    main(["arreglar", "pendientes", "--resultados", res, "--uno", "1"])
    assert main(["arreglar", "pendientes", "--resultados", res, "--aplicar", "1"]) == 0
    return res


def test_s04_deshacer_normal_sigue_igual(mundo):
    repo, _ = mundo
    res = _aplicado(repo)
    assert (repo / "nginx.conf").read_text() != NGINX
    assert main(["arreglar", "pendientes", "--resultados", res, "--deshacer", "1"]) == 0
    assert (repo / "nginx.conf").read_bytes() == NGINX.encode()


def _hostil(repo, respaldo, sha_antes=None, sha_despues=None):
    conf = repo / "redis.conf"
    conf.write_text("port 6379\n")
    reg = [{"archivo": str(conf.resolve()), "respaldo": str(respaldo), "sha256_antes": sha_antes,
            "sha256_despues": sha_despues or hashlib.sha256(conf.read_bytes()).hexdigest(), "deshecho": False}]
    (repo / ".pqc" / "arreglos.json").write_text(json.dumps(reg))
    return conf


def test_s04_respaldo_fuera_de_la_carpeta(mundo):
    repo, fuera = mundo
    llave = fuera / "id_ed25519"
    llave.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETO\n")
    conf = _hostil(repo, llave, hashlib.sha256(llave.read_bytes()).hexdigest())
    with pytest.raises(ap.RespaldoInseguro) as e:
        ap.deshacer(conf, repo / ".pqc" / "arreglos.json")
    assert " / " in str(e.value) and conf.read_text() == "port 6379\n"


def test_s04_respaldo_enlace_o_huella_distinta(mundo):
    repo, fuera = mundo
    llave = fuera / "id"
    llave.write_text("SECRETO\n")
    sha = hashlib.sha256(llave.read_bytes()).hexdigest()
    nombre = "redis.conf" + ap.SUFIJO + "20260101-000000"
    os.symlink(llave, repo / nombre)   # nombre correcto, pero es un enlace
    conf = _hostil(repo, repo / nombre, sha)
    with pytest.raises(ap.RespaldoInseguro):
        ap.deshacer(conf, repo / ".pqc" / "arreglos.json")
    os.unlink(repo / nombre)
    (repo / nombre).write_text("otra cosa\n")   # archivo normal, huella que no coincide
    with pytest.raises(ap.RespaldoInseguro):
        ap.deshacer(conf, repo / ".pqc" / "arreglos.json")
    (repo / nombre).write_text("port 1\n")      # sin huella en el registro: se rechaza
    conf = _hostil(repo, repo / nombre, None)
    with pytest.raises(ap.RespaldoInseguro):
        ap.deshacer(conf, repo / ".pqc" / "arreglos.json")
    assert conf.read_text() == "port 6379\n"


def test_s04_nombre_ajeno(mundo):
    repo, _ = mundo
    ajeno = repo / "nginx.conf"
    conf = _hostil(repo, ajeno, hashlib.sha256(ajeno.read_bytes()).hexdigest())
    with pytest.raises(ap.RespaldoInseguro):
        ap.deshacer(conf, repo / ".pqc" / "arreglos.json")


# ---------------------------------------------------------------- V-1 (el objetivo del historial no es la raíz)
def _historial_hostil(repo, objetivo, archivo="config"):
    hist = repo / ".pqc" / "historial"
    hist.mkdir(parents=True, exist_ok=True)
    d = {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": objetivo, "fecha": "2026-12-14T00:00:00",
         "hallazgos": [_h("PQC-SSH-001", archivo)]}
    (hist / "a.json").write_text(json.dumps(d))


@pytest.mark.parametrize("variante", ["relativo", "absoluto", "enlace", "vacio"])
def test_v1_objetivo_hostil_no_es_base(tmp_path, monkeypatch, capsys, variante):
    casa, cfg, repo = _casa(tmp_path)
    cfg.write_text(SSH_CLIENTE.replace("Host *\n", "Port 22\n"))   # sshd_config-like: nombre `config` sin tipo -> usa ssh-cliente por nombre
    objetivo = {"relativo": "../../.ssh", "absoluto": str(casa / ".ssh"), "vacio": "", "enlace": "via"}[variante]
    if variante == "enlace":
        os.symlink(casa / ".ssh", repo / "via")
    _historial_hostil(repo, objetivo)
    monkeypatch.chdir(repo)
    antes = cfg.read_bytes()
    main(["arreglar", "pendientes", "--uno", "1"])
    main(["arreglar", "pendientes", "--aplicar", "1"])
    assert cfg.read_bytes() == antes
    assert not list(cfg.parent.glob("*pqc-respaldo*"))
    if variante in ("relativo", "absoluto", "enlace"):
        assert "rechazo este resultado" in capsys.readouterr().err


def test_v1_objetivo_propio_sigue_funcionando(mundo, capsys):
    repo, _ = mundo
    res = _res(repo, "nginx.conf")   # objetivo = la carpeta de trabajo
    assert main(["arreglar", "pendientes", "--resultados", res]) == 0
    assert "nginx.conf" in capsys.readouterr().out


# ---------------------------------------------------------------- V-3 (leer sin seguir enlaces)
def test_v3_tareas_y_seguimiento_no_leen_por_enlace(mundo):
    repo, fuera = mundo
    from tepantli.app import tareas as TA
    from tepantli import seguimiento as SG
    for modulo, nombre, error in ((TA, "tareas.json", TA.ErrorTareas), (SG, "seguimiento.json", ValueError)):
        (fuera / nombre).write_text('{"tareas": {}, "proveedores": {}, "secreto": "FUERA"}')
        os.symlink(fuera / nombre, repo / ".pqc" / nombre)
        with pytest.raises(error):
            modulo.cargar(repo / ".pqc" / nombre)
        os.unlink(repo / ".pqc" / nombre)
    (repo / ".pqc").rename(repo / "pqc-real")
    os.symlink(repo / "pqc-real", repo / ".pqc")   # `.pqc` entero como enlace
    with pytest.raises(TA.ErrorTareas):
        (repo / "pqc-real" / "tareas.json").write_text(json.dumps(TA.vacio()))
        TA.cargar(repo / ".pqc" / "tareas.json")
