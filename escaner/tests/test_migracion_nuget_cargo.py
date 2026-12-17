"""R23.4: `arreglar pendientes` y `arreglar plan` incluyen NuGet y Cargo (PQC-DEP-021/022/023).

Solo se cambia con fuente: BouncyCastle.Cryptography < 2.5.0 -> 2.5.0 y rustls de una serie anterior a 0.23 -> 0.23.22 (versión simple).
Todo lo demás (rustls sin aws_lc_rs, Cargo.lock, rangos) es guía y nunca se escribe.
"""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.codigo.escaner import escanear_ruta
from tepantli.migracion import deps as DP
from tepantli.migracion import pendientes as P
from tepantli.migracion.plan import construir, texto

CSPROJ = """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <!-- criptografía -->
    <PackageReference Include="BouncyCastle.Cryptography" Version="2.3.1" />
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>
"""
CSPROJ_HIJO = """<Project>
  <ItemGroup>
    <PackageReference Include="BouncyCastle.Cryptography">
      <Version>2.1.0</Version>
    </PackageReference>
  </ItemGroup>
</Project>
"""
PKGCFG = '<?xml version="1.0" encoding="utf-8"?>\r\n<packages>\r\n  <package id="BouncyCastle.Cryptography" version="2.2.1" targetFramework="net48" />\r\n</packages>\r\n'
CSPROJ_RANGO = '<Project><ItemGroup><PackageReference Include="BouncyCastle.Cryptography" Version="[2.0,2.4)" /></ItemGroup></Project>\n'
CARGO = """[package]
name = "demo"

[dependencies]
rustls = "0.22"
serde = "1"
"""
CARGO_TABLA = """[dependencies.rustls]
version = "0.21.5"
features = ["dangerous_configuration"]
"""
CARGO_SIN_AWS = """[dependencies]
rustls = { version = "0.23.10", default-features = false, features = ["std", "ring"] }
"""
CARGO_LOCK = """[[package]]
name = "rustls"
version = "0.23.25"
dependencies = [
 "ring",
 "zeroize",
]

[[package]]
name = "ring"
version = "0.17.8"
"""


def _res(tmp):
    return {"objetivo": str(tmp), "hallazgos": [h.to_dict() if hasattr(h, "to_dict") else vars(h) for h in escanear_ruta(tmp)]}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "App.csproj").write_text(CSPROJ)
    (tmp_path / "Rango.csproj").write_text(CSPROJ_RANGO)
    (tmp_path / "Cargo.toml").write_text(CARGO)
    (tmp_path / "sinaws").mkdir()
    (tmp_path / "sinaws" / "Cargo.toml").write_text(CARGO_SIN_AWS)
    (tmp_path / "lock").mkdir()
    (tmp_path / "lock" / "Cargo.lock").write_text(CARGO_LOCK)
    res = _res(tmp_path)
    (tmp_path / "res.json").write_text(json.dumps(res, default=str))
    return tmp_path, res


def test_el_escaner_ve_las_tres_reglas(repo):
    _, res = repo
    assert {"PQC-DEP-021", "PQC-DEP-022", "PQC-DEP-023"} <= {h["regla"] for h in res["hallazgos"]}


def test_proponer_nuget_csproj_y_hijo():
    p = DP.proponer_nuget(CSPROJ)
    assert p.hay_cambios and 'Version="2.5.0"' in p.nuevo and 'Version="13.0.3"' in p.nuevo and "<!-- criptografía -->" in p.nuevo
    assert "2.3.1" in p.cambios[0] and "2.5.0" in p.cambios[0] and not p.a_mano
    q = DP.proponer_nuget(CSPROJ_HIJO)
    assert "<Version>2.5.0</Version>" in q.nuevo


def test_proponer_nuget_packages_config_conserva_crlf():
    p = DP.proponer_nuget(PKGCFG)
    assert 'version="2.5.0"' in p.nuevo and p.nuevo.count("\r\n") == PKGCFG.count("\r\n")


def test_nuget_rango_es_solo_guia():
    p = DP.proponer_nuget(CSPROJ_RANGO)
    assert not p.hay_cambios and p.a_mano and p.nuevo == CSPROJ_RANGO
    assert any("no es un número simple" in a and "2.5.0" in a for a in p.avisos)


def test_proponer_cargo_linea_y_tabla():
    p = DP.proponer_cargo(CARGO)
    assert 'rustls = "0.23.22"' in p.nuevo and 'serde = "1"' in p.nuevo and p.hay_cambios
    q = DP.proponer_cargo(CARGO_TABLA)
    assert 'version = "0.23.22"' in q.nuevo and 'features = ["dangerous_configuration"]' in q.nuevo


def test_cargo_sin_aws_y_lock_son_guia():
    for t in (CARGO_SIN_AWS, CARGO_LOCK):
        p = DP.proponer_cargo(t)
        assert not p.hay_cambios and p.a_mano and p.nuevo == t and p.avisos
    assert any("aws_lc_rs" in a for a in DP.proponer_cargo(CARGO_SIN_AWS).avisos)


def test_pendientes_estados(repo):
    _, res = repo
    it = {x["archivo"]: x for x in P.reunir(res)}
    assert it["App.csproj"]["estado"] == "pendiente" and it["App.csproj"]["tipo"] == "deps-nuget"
    assert it["Cargo.toml"]["estado"] == "pendiente" and it["Cargo.toml"]["tipo"] == "deps-cargo"
    assert it["Rango.csproj"]["estado"] == "a_mano"
    assert it["sinaws/Cargo.toml"]["estado"] == "a_mano"
    assert it["lock/Cargo.lock"]["estado"] == "a_mano"


def test_plan_es_en(repo):
    _, res = repo
    for idi, solo in (("es", "Solo guía"), ("en", "Guide only")):
        pasos = {p["archivo"]: p for p in construir(res, idi, "2026-12-14")["pasos"]}
        assert any("pqc-scan arreglar dependencias App.csproj --copia" in a for a in pasos["App.csproj"]["antes"])
        assert any("--aplicar" in a for a in pasos["Cargo.toml"]["antes"]) and pasos["Cargo.toml"]["aplicar"]
        for n in ("Rango.csproj", "sinaws/Cargo.toml", "lock/Cargo.lock"):
            assert pasos[n]["aplicar"] is None and any(solo in a for a in pasos[n]["antes"])
    assert "cargo" in texto(res, "es", "2026-12-14") and "dotnet" in texto(res, "en", "2026-12-14")


def test_plan_y_pendientes_no_aplican_nada(repo, capsys):
    tmp, _ = repo
    antes = {str(p.relative_to(tmp)): p.read_bytes() for p in tmp.rglob("*") if p.is_file()}
    assert main(["arreglar", "pendientes", "--resultados", "res.json"]) == 0
    out = capsys.readouterr().out
    assert "[deps-nuget] App.csproj" in out and "[deps-cargo] Cargo.toml" in out
    assert main(["arreglar", "plan", "--resultados", "res.json"]) == 0
    assert {str(p.relative_to(tmp)): p.read_bytes() for p in tmp.rglob("*") if p.is_file()} == antes and not (tmp / ".pqc").exists()


def test_aplicar_exige_diff_deshacer_y_guia_no_cambia(repo):
    tmp, res = repo
    n = {x["archivo"]: x["n"] for x in P.reunir(res)}
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base + ["--aplicar", str(n["App.csproj"])]) == 2
    assert "2.3.1" in (tmp / "App.csproj").read_text()
    assert main(base + ["--uno", str(n["App.csproj"])]) == 0
    assert main(base + ["--aplicar", str(n["App.csproj"])]) == 0
    assert 'Version="2.5.0"' in (tmp / "App.csproj").read_text()
    assert main(base + ["--deshacer", str(n["App.csproj"])]) == 0
    assert (tmp / "App.csproj").read_text() == CSPROJ
    for g in ("Rango.csproj", "sinaws/Cargo.toml", "lock/Cargo.lock"):
        main(base + ["--aplicar", str(n[g])])
    assert (tmp / "Rango.csproj").read_text() == CSPROJ_RANGO
    assert (tmp / "sinaws" / "Cargo.toml").read_text() == CARGO_SIN_AWS
    assert (tmp / "lock" / "Cargo.lock").read_text() == CARGO_LOCK


def test_arreglar_dependencias_directo(repo, capsys):
    tmp, _ = repo
    assert main(["arreglar", "dependencias", "Cargo.toml"]) == 0
    assert "0.23.22" in capsys.readouterr().out and 'rustls = "0.22"' in (tmp / "Cargo.toml").read_text()
    assert main(["arreglar", "dependencias", "Cargo.toml", "--copia", "prueba"]) == 0
    assert 'rustls = "0.22"' in (tmp / "Cargo.toml").read_text()
