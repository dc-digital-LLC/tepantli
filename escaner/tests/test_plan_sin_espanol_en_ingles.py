"""R26.4: `arreglar plan --idioma en` no deja texto en español (los avisos de los módulos de migración incluidos)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from tepantli.codigo.escaner import escanear_ruta
from tepantli.migracion.plan import construir, texto

RAIZ = Path(__file__).resolve().parents[2]
ARCHIVOS = {
    "nginx.conf": "server {\n listen 443 ssl;\n ssl_protocols TLSv1 TLSv1.2;\n ssl_ecdh_curve prime256v1;\n}\n",
    "sshd_config": "KexAlgorithms diffie-hellman-group1-sha1\nHostKey /etc/ssh/ssh_host_rsa_key\n",
    "postgresql.conf": "ssl = on\nssl_min_protocol_version = TLSv1\n",
    "redis.conf": 'tls-protocols "TLSv1 TLSv1.1"\n',
    "main.cf": "smtpd_tls_protocols = TLSv1\n",
    "java.security": "jdk.tls.disabledAlgorithms=SSLv3\n",
    "server.ovpn": "proto udp\ncipher BF-CBC\ntls-version-min 1.0\n",
    "envoy.yaml": "static_resources:\n  listeners:\n  - tls_params:\n      ecdh_curves: [P-256]\n",
    "pom.xml": "<project><dependencies><dependency><groupId>org.bouncycastle</groupId>"
               "<artifactId>bcprov-jdk15on</artifactId><version>1.70</version></dependency></dependencies></project>",
    "requirements.txt": "pycryptodome==3.20.0\nkyber-py==1.0\n",
    "Cargo.toml": '[dependencies]\nrustls = "0.20"\n',
    "alb.tf": 'resource "aws_lb_listener" "x" {\n protocol = "HTTPS"\n ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n',
    "app.py": 'import hashlib\nh = hashlib.md5(b"x")\n',
}
# marcas del español: tildes, ñ, signos y palabras comunes de los avisos
ESPANOL = re.compile(r"[áéíóúñ¿¡]|\b(revisa|llaves?|servidor(es)?|línea|solo|tú|puede|no se|pruebas?|cambia|si existe)\b", re.I)
CAMPOS = ("titulo", "antes", "despues", "deshacer", "avisos", "ver_etiqueta", "rotacion")


def _textos(o):
    if isinstance(o, str):
        yield o
    elif isinstance(o, (list, tuple)):
        for x in o:
            yield from _textos(x)
    elif isinstance(o, dict):
        for x in o.values():
            yield from _textos(x)


def _resultado(raiz: Path) -> dict:
    return {"objetivo": str(raiz), "hallazgos": [h.to_dict() if hasattr(h, "to_dict") else vars(h)
                                                  for h in escanear_ruta(raiz)]}


def _espanol_en(plan: dict) -> list[str]:
    malos = []
    for p in plan["pasos"]:
        for campo in CAMPOS:
            for t in _textos(p.get(campo, [])):
                # `--copia ./prueba` es el nombre fijo de la carpeta del comando, no texto
                if ESPANOL.search(t.replace(p["archivo"], "").replace("./prueba", "").replace("--llaves-host", "")):
                    malos.append(f"{p['archivo']} [{campo}]: {t[:120]}")
    return malos


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for n, c in ARCHIVOS.items():
        (tmp_path / n).write_text(c)
    return tmp_path


@pytest.mark.parametrize("fuente", ["varios", "demo/tienda", "demo-eua/contratista"])
def test_plan_en_ingles_sin_espanol(fuente, repo, monkeypatch):
    raiz = repo
    if fuente != "varios":
        raiz = RAIZ / "pruebas" / fuente
        if not raiz.is_dir():
            pytest.skip("no está la carpeta de demo")
        monkeypatch.chdir(raiz)
    res = _resultado(raiz)
    plan = construir(res, "en", "2026-12-12")
    assert plan["pasos"]
    assert _espanol_en(plan) == []
    md = texto(res, "en", "2026-12-12")
    assert not re.search(r"[áéíóúñ¿¡]", md.replace("Meta", ""))


def test_varios_modulos_aportan_avisos(repo):
    plan = construir(_resultado(repo), "en", "2026-12-12")
    con_avisos = {p["archivo"] for p in plan["pasos"] if p["avisos"]}
    assert {"nginx.conf", "sshd_config", "postgresql.conf", "redis.conf", "main.cf", "java.security",
            "server.ovpn", "envoy.yaml", "pom.xml", "requirements.txt", "Cargo.toml"} <= con_avisos


def test_plan_en_espanol_conserva_el_texto(repo):
    plan = construir(_resultado(repo), "es", "2026-12-12")
    todo = " ".join(_textos([p["avisos"] for p in plan["pasos"]]))
    assert "solo guía, no se cambia" in todo and "reinicia tú el servicio" in todo
    assert any("(valida con" in a for p in plan["pasos"] for a in p["antes"])
