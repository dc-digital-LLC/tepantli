"""R8.22: pqc-scan sbom y lectura de SBOM dentro de `codigo`. Los SBOM de abajo están armados a mano."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from _entorno import entorno_minimo

from tepantli.codigo import sbom
from tepantli.codigo.escaner import escanear_ruta

RAIZ = Path(__file__).resolve().parent.parent


def cdx(*comps):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": list(comps)})


def comp(name, version, purl, **kw):
    return {"type": "library", "name": name, "version": version, "purl": purl, **kw}


CDX_MIXTO = cdx(
    comp("pycryptodome", "42.0.0", "pkg:pypi/pycryptodome@42.0.0"),
    comp("pqcrypto", "0.1.0", "pkg:pypi/pqcrypto@0.1.0"),
    comp("node-forge", "1.3.1", "pkg:npm/node-forge@1.3.1"),
    comp("bcprov-jdk18on", "1.77", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.77"),
    comp("requests", "2.31.0", "pkg:pypi/requests@2.31.0"),
    comp("openssl", "3.0.13", "pkg:deb/debian/openssl@3.0.13?arch=amd64"),
)


def ids(hs):
    return sorted(h.regla for h in hs)


def test_cyclonedx_json_mixto():
    hs = sbom.escanear(CDX_MIXTO, "bom.json")
    r = ids(hs)
    assert "PQC-DEP-001" in r and "PQC-DEP-002" in r and "PQC-DEP-003" in r
    assert "PQC-DEP-010" in r
    assert all(h.nivel in ("amarillo", "verde") for h in hs)
    assert not any("requests" in (h.evidencia.get("paquete") or "") for h in hs)


def test_openssl_nuevo_no_marca():
    t = cdx(comp("openssl", "3.5.1", "pkg:deb/debian/openssl@3.5.1"))
    assert sbom.escanear(t, "bom.json") == []


def test_bouncycastle_nuevo_no_marca_002():
    t = cdx(comp("bcprov-jdk18on", "1.80", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80"))
    assert "PQC-DEP-002" not in ids(sbom.escanear(t, "bom.json"))


def test_kyber_borrador_amarillo():
    t = cdx(comp("pqcrypto-kyber", "0.2", "pkg:cargo/pqcrypto-kyber@0.2"))
    hs = sbom.escanear(t, "bom.json")
    assert hs and hs[0].regla == "PQC-DEP-004" and hs[0].nivel == "amarillo"


@pytest.mark.parametrize("purl,esperado", [
    ("pkg:golang/golang.org/x/crypto@v0.20.0", "PQC-DEP-001"),
    ("pkg:nuget/BouncyCastle.Cryptography@2.2.1", "PQC-DEP-021"),
    ("pkg:composer/phpseclib/phpseclib@3.0.0", "PQC-DEP-001"),
    ("pkg:gem/rbnacl@7.0.0", None),
    ("pkg:npm/%40noble/curves@1.4.0", "PQC-DEP-001"),
])
def test_ecosistemas_purl(purl, esperado):
    nombre = purl.split("/")[-1].split("@")[0]
    hs = sbom.escanear(cdx(comp(nombre, "1.0", purl)), "bom.json")
    if esperado:
        assert esperado in ids(hs), (purl, ids(hs))


def test_parsear_purl():
    assert sbom.parsear_purl("pkg:npm/%40noble/curves@1.4.0") == ("npm", "@noble/curves", "1.4.0")
    assert sbom.parsear_purl("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.77?type=jar") == \
        ("maven", "org.bouncycastle:bcprov-jdk18on", "1.77")
    assert sbom.parsear_purl("no-es-purl") is None


def test_cyclonedx_componentes_anidados():
    t = cdx({"type": "application", "name": "app", "components": [
        comp("pycryptodome", "41.0.0", "pkg:pypi/pycryptodome@41.0.0")]})
    assert "PQC-DEP-001" in ids(sbom.escanear(t, "bom.json"))


def test_cyclonedx_xml():
    x = ('<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">'
         '<components><component type="library"><name>pycryptodome</name><version>42.0.0</version>'
         '<purl>pkg:pypi/pycryptodome@42.0.0</purl></component></components></bom>')
    formato, paq = sbom.leer(x)
    assert formato == "CycloneDX XML" and len(paq) == 1
    assert "PQC-DEP-001" in ids(sbom.escanear(x, "bom.xml"))


def test_xml_con_entidades_se_rechaza():
    x = '<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY a "aaaa">]><bom><components/></bom>'
    with pytest.raises(sbom.SbomMalFormado):
        sbom.leer(x)


SPDX_JSON = json.dumps({
    "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "x",
    "packages": [
        {"SPDXID": "SPDXRef-1", "name": "pycryptodome", "versionInfo": "42.0.0",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                           "referenceLocator": "pkg:pypi/pycryptodome@42.0.0"}]},
        {"SPDXID": "SPDXRef-2", "name": "liboqs-python", "versionInfo": "0.10.0",
         "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                           "referenceLocator": "pkg:pypi/liboqs-python@0.10.0"}]},
        {"SPDXID": "SPDXRef-3", "name": "sin-purl", "versionInfo": "1.0"},
    ]})

SPDX_TV = """SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
DocumentName: x

PackageName: pycryptodome
SPDXID: SPDXRef-1
PackageVersion: 42.0.0
ExternalRef: PACKAGE-MANAGER purl pkg:pypi/pycryptodome@42.0.0

PackageName: bcprov-jdk18on
SPDXID: SPDXRef-2
PackageVersion: 1.76
ExternalRef: PACKAGE-MANAGER purl pkg:maven/org.bouncycastle/bcprov-jdk18on@1.76
"""


def test_spdx_json():
    formato, paq = sbom.leer(SPDX_JSON)
    assert formato == "SPDX JSON" and len(paq) == 3
    assert "PQC-DEP-001" in ids(sbom.escanear(SPDX_JSON, "x.spdx.json"))


def test_spdx_tag_value():
    formato, paq = sbom.leer(SPDX_TV)
    assert formato == "SPDX tag-value" and len(paq) == 2
    r = ids(sbom.escanear(SPDX_TV, "x.spdx"))
    assert "PQC-DEP-001" in r and "PQC-DEP-002" in r


@pytest.mark.parametrize("malo", ["", "   ", "{no es json", "[1,2]", '{"hola": 1}', "texto suelto", "<bom><roto>"])
def test_mal_formados(malo):
    with pytest.raises(sbom.SbomMalFormado):
        sbom.leer(malo)


def correr(*args):
    return subprocess.run([sys.executable, "-m", "tepantli", *args], cwd=RAIZ, capture_output=True, text=True, encoding="utf-8",
                          env=entorno_minimo(PYTHONPATH=str(RAIZ), PATH="/usr/bin:/bin"))


def test_cli_texto_y_json(tmp_path):
    f = tmp_path / "bom.json"
    f.write_text(CDX_MIXTO)
    r = correr("sbom", str(f))
    assert r.returncode == 0, r.stderr
    assert "PQC-DEP-001" in r.stdout and "paquetes leídos" in r.stdout
    r = correr("sbom", str(f), "--idioma", "en")
    assert "packages read" in r.stdout
    r = correr("sbom", str(f), "--json")
    d = json.loads(r.stdout)
    assert d["tipo"] == "sbom" and d["sbom"]["paquetes"] == 6
    assert d["resumen"]["semaforo"] == "amarillo"


def test_cli_mal_formado_sale_2(tmp_path):
    f = tmp_path / "bom.json"
    f.write_text("{esto no es json")
    r = correr("sbom", str(f))
    assert r.returncode == 2 and "Error" in r.stderr


def test_cli_archivo_inexistente(tmp_path):
    assert correr("sbom", str(tmp_path / "no.json")).returncode == 2


def test_codigo_lee_sbom_en_carpeta(tmp_path):
    (tmp_path / "bom.json").write_text(CDX_MIXTO)
    (tmp_path / "app.cdx.json").write_text(cdx(comp("node-forge", "1.3.1", "pkg:npm/node-forge@1.3.1")))
    (tmp_path / "x.spdx.json").write_text(SPDX_JSON)
    (tmp_path / "y.spdx").write_text(SPDX_TV)
    (tmp_path / "roto.cdx.json").write_text("{no es json")
    res = escanear_ruta(str(tmp_path))
    hs = res.hallazgos if hasattr(res, "hallazgos") else res
    archivos = {h.archivo for h in hs}
    assert {"bom.json", "app.cdx.json", "x.spdx.json", "y.spdx"} <= archivos
    assert "roto.cdx.json" not in archivos


def test_sin_red():
    fuente = Path(sbom.__file__).read_text()
    for prohibido in ("import socket", "urllib.request", "import requests", "http.client"):
        assert prohibido not in fuente


# R14.4: formas oficiales (spdx-spec support/2.3 examples y support/3.0 examples/jsonld/package_sbom.json)
SPDX3 = json.dumps({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
    {"type": "CreationInfo", "@id": "_:creationinfo"},
    {"type": "software_Package", "spdxId": "http://x/p1", "name": "pycryptodome", "software_packageVersion": "42.0.0",
     "software_packageUrl": "pkg:pypi/pycryptodome@42.0.0"},
    {"type": "software_Package", "spdxId": "http://x/p2", "name": "liboqs-python", "software_packageVersion": "0.10.0",
     "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl",
                             "identifier": "pkg:pypi/liboqs-python@0.10.0"}]},
    {"type": "software_Package", "spdxId": "http://x/p3", "name": "sin-purl", "software_packageVersion": "1.0"},
    {"type": "software_File", "spdxId": "http://x/f", "name": "a.c"},
]})


def test_spdx3_jsonld():
    formato, paq = sbom.leer(SPDX3)
    assert formato == "SPDX 3 JSON-LD" and [p.nombre for p in paq] == ["pycryptodome", "liboqs-python", "sin-purl"]
    assert paq[0].ecosistema and paq[1].purl == "pkg:pypi/liboqs-python@0.10.0"
    assert "PQC-DEP-001" in ids(sbom.escanear(SPDX3, "x.spdx.json"))


def test_spdx3_roto():
    for t in ('{"@graph": 5}', '{"@graph": [1, null, {"type": "software_Package"}]}'):
        try:
            sbom.leer(t)
        except sbom.SbomMalFormado:
            pass


def test_spdx23_externalref_otras_categorias_no_son_purl():
    t = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [{"name": "x", "versionInfo": "1", "externalRefs": [
        {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:x:x:1:*:*:*:*:*:*:*"}]}]})
    _, paq = sbom.leer(t)
    assert paq[0].purl is None
