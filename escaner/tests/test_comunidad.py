"""Vigila los archivos de comunidad: existen, sin correos, sin precios, sin promesas."""
from __future__ import annotations

import pathlib
import re

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]
ARCHIVOS = [
    "CONTRIBUTING.md",
    "CODIGO_DE_CONDUCTA.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    ".github/ISSUE_TEMPLATE/falso_positivo.md",
    ".github/ISSUE_TEMPLATE/regla_nueva.md",
    ".github/ISSUE_TEMPLATE/error.md",
    ".github/ISSUE_TEMPLATE/config.yml",
]


def _t(rel):
    return (RAIZ / rel).read_text(encoding="utf-8")


@pytest.mark.parametrize("rel", ARCHIVOS)
def test_existe(rel):
    assert (RAIZ / rel).is_file() and _t(rel).strip()


@pytest.mark.parametrize("rel", ARCHIVOS)
def test_sin_correos(rel):
    assert not re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", _t(rel))


@pytest.mark.parametrize("rel", ARCHIVOS)
def test_sin_precios(rel):
    t = _t(rel).lower()
    assert "$" not in t and "precio" not in t
    assert not re.search(r"\bprice|pricing\b|\busd\b|\bmxn\b", t)


@pytest.mark.parametrize("rel", ARCHIVOS)
def test_sin_promesas(rel):
    t = _t(rel).lower()
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b", t)


def test_config_sin_issues_en_blanco():
    assert "blank_issues_enabled: false" in _t(".github/ISSUE_TEMPLATE/config.yml")


def test_security_canal_privado_de_github():
    t = _t("SECURITY.md")
    assert "[canal de reporte" not in t and "[reporting channel" not in t
    assert "lo define el titular del proyecto" not in t and "to be defined by el titular del proyecto" not in t
    assert t.count("Report a vulnerability") == 2  # ES y EN
    assert "reporte privado de vulnerabilidades de GitHub" in t and "GitHub private vulnerability reporting" in t
    assert "cuando el repositorio sea público" in t and "when the repository becomes public" in t
    assert not re.search(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", t)  # sin correo


def test_cryptography_en_avisos():
    t = _t("THIRD_PARTY_NOTICES.md")
    assert "cryptography" in t and "Apache-2.0" in t and "BSD-3-Clause" in t
