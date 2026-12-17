"""R40 (O-073): `pqc-scan verificar --exigir-firma` (apagado por defecto): sin firma, firma mala o sin revisar = código distinto de 0."""
from __future__ import annotations

import json

import pytest

from test_evidencia import ANTES, DESPUES, _OqsFalso
from tepantli.cli import main
from tepantli.reportes import evidencia, firma, manifiesto


@pytest.fixture(autouse=True)
def _sin_liboqs(monkeypatch):
    monkeypatch.setenv(firma.SIN_LIBOQS, "1")


def _firmado(tmp_path, **kw):
    salida = tmp_path / "ev"
    evidencia.escribir_paquete([ANTES], salida, [DESPUES], fecha="2026-12-15T13:00:00+00:00", **kw)
    return salida


def test_sin_firma(tmp_path, capsys):
    d = tmp_path / "plano"
    d.mkdir()
    (d / "a.txt").write_text("hola", encoding="utf-8")
    manifiesto.escribir(d)
    assert main(["verificar", str(d)]) == 0            # sin la opción, igual que antes
    capsys.readouterr()
    assert main(["verificar", str(d), "--exigir-firma"]) != 0
    assert "NO trae firma" in capsys.readouterr().out
    assert main(["verificar", str(d), "--exigir-firma", "--idioma", "en"]) != 0
    assert "has NO signature" in capsys.readouterr().out
    assert main(["verificar", str(d), "--exigir-firma", "--json"]) != 0
    assert json.loads(capsys.readouterr().out)["exigir_firma"] == {"cumplida": False, "motivo": "sin_firma"}


def test_firma_buena_ed25519(tmp_path, capsys):
    d = _firmado(tmp_path)
    assert main(["verificar", str(d), "--exigir-firma"]) == 0
    assert "--exigir-firma" not in capsys.readouterr().out
    assert main(["verificar", str(d), "--exigir-firma", "--json"]) == 0
    j = json.loads(capsys.readouterr().out)
    assert j["exigir_firma"]["cumplida"] and j["firma"]["estado"] == "valida"


def test_firma_alterada(tmp_path, capsys):
    d = _firmado(tmp_path)
    p = d / manifiesto.FIRMA
    f = json.loads(p.read_text(encoding="utf-8"))
    f["firma"] = ("A" if f["firma"][0] != "A" else "B") + f["firma"][1:]
    p.write_text(json.dumps(f), encoding="utf-8")
    assert main(["verificar", str(d)]) == 1             # ya fallaba sin la opción
    capsys.readouterr()
    assert main(["verificar", str(d), "--exigir-firma"]) == 1
    assert "NO es válida" in capsys.readouterr().out
    assert main(["verificar", str(d), "--exigir-firma", "--idioma", "en"]) == 1
    assert "NOT valid" in capsys.readouterr().out


def test_firma_borrada_con_la_opcion(tmp_path):
    d = _firmado(tmp_path)
    (d / manifiesto.FIRMA).unlink()
    assert main(["verificar", str(d), "--exigir-firma"]) != 0


def test_ml_dsa_sin_liboqs_no_cuenta(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(firma, "detectar_liboqs", lambda: _OqsFalso())
    d = _firmado(tmp_path)
    assert main(["verificar", str(d), "--exigir-firma"]) == 0      # con liboqs sí se revisa
    capsys.readouterr()
    monkeypatch.setattr(firma, "detectar_liboqs", lambda: None)    # quien revisa no tiene liboqs
    assert main(["verificar", str(d)]) == 0                        # sin la opción: sigue saliendo 0
    capsys.readouterr()
    assert main(["verificar", str(d), "--exigir-firma"]) == 2
    assert "NO se pudo revisar" in capsys.readouterr().out
    assert main(["verificar", str(d), "--exigir-firma", "--idioma", "en"]) == 2
    assert "could NOT be checked" in capsys.readouterr().out
