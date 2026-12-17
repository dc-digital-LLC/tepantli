"""Valida los CBOM que generamos contra el esquema oficial CycloneDX 1.6 y 1.7 (copia en tests/datos/cyclonedx/).

Se salta si `jsonschema` no está instalado (no es dependencia del paquete).
"""
import json
import pathlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

jsonschema = pytest.importorskip("jsonschema")
referencing = pytest.importorskip("referencing")

from tepantli.cli import main
from test_inventario import lista, sin_pausa  # noqa: F401
from test_red import srv, ssh_falso  # noqa: F401
from test_reporte_eua import _caso, _generar

DIR = pathlib.Path(__file__).resolve().parents[1] / "tepantli" / "datos" / "cyclonedx"


VERSIONES = ("1.6", "1.7")
CLIENTEPRUEBA = pathlib.Path(__file__).resolve().parents[2] / "pruebas" / "clienteprueba" / "eua" / "cbom.cdx.json"


def validador(version="1.7"):
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7
    principal = f"bom-{version}.schema.json"
    archivos = (principal, "spdx.schema.json", "jsf-0.82.schema.json") + (
        ("cryptography-defs.schema.json",) if version == "1.7" else ())
    cargados = {n: json.loads((DIR / n).read_text(encoding="utf-8")) for n in archivos}
    registro = Registry()
    for nombre, esquema in cargados.items():
        recurso = Resource.from_contents(esquema, default_specification=DRAFT7)
        registro = registro.with_resource(esquema["$id"], recurso).with_resource(nombre, recurso)
    return jsonschema.Draft7Validator(cargados[principal], registry=registro)


def validar(doc, version=None):
    version = version or doc.get("specVersion", "1.7")
    errores = sorted(validador(version).iter_errors(doc), key=lambda e: list(e.path))
    assert not errores, "\n".join(f"{'/'.join(map(str, e.absolute_path))}: {e.message[:200]}" for e in errores[:10])


def test_el_validador_rechaza_un_cbom_malo():
    for v in VERSIONES:
        with pytest.raises(AssertionError):
            validar({"bomFormat": "CycloneDX", "specVersion": v, "components": [{"type": "nada"}]})


def test_red_cbom_valida(srv, ssh_falso, tmp_path, capsys, sin_pausa):  # noqa: F811
    a = srv()
    b = srv(llave=ec.generate_private_key(ec.SECP256R1()))
    p = ssh_falso(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519", "rsa-sha2-512"])
    f = lista(tmp_path, f"127.0.0.1:{a.puerto}\n127.0.0.1:{b.puerto}\n127.0.0.1:{p} ssh\n")
    cb = tmp_path / "red.cdx.json"
    main(["red", "--lista", f, "--confirmar-objetivos", "--cbom", str(cb)])
    doc = json.loads(cb.read_text())
    assert doc["components"] and doc["services"]
    validar(doc)


def test_reporte_eua_cbom_valido(tmp_path):
    _, _, cbom = _generar(tmp_path)
    assert cbom["components"]
    validar(cbom)


def test_codigo_cbom_valido(tmp_path, capsys):
    (tmp_path / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"
                                   "import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "requirements.txt").write_text("pycrypto==2.6\n")
    cb = tmp_path / "c.cdx.json"
    main(["codigo", str(tmp_path), "--cbom", str(cb)])
    validar(json.loads(cb.read_text()))


def _codigo_demo(tmp_path, *extra):
    (tmp_path / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"
                                   "import hashlib\nhashlib.md5(b'x')\n")
    cb = tmp_path / "c.cdx.json"
    main(["codigo", str(tmp_path), "--cbom", str(cb), *extra])
    return json.loads(cb.read_text())


def test_por_defecto_escribe_1_7(tmp_path, capsys):
    doc = _codigo_demo(tmp_path)
    assert doc["specVersion"] == "1.7"
    validar(doc, "1.7")


def test_version_cbom_1_6_sigue_disponible(tmp_path, capsys):
    doc = _codigo_demo(tmp_path, "--version-cbom", "1.6")
    assert doc["specVersion"] == "1.6"
    validar(doc, "1.6")


def test_version_cbom_invalida_se_rechaza(tmp_path, capsys):
    with pytest.raises(SystemExit):
        _codigo_demo(tmp_path, "--version-cbom", "1.4")


@pytest.mark.parametrize("version", VERSIONES)
def test_eua_cbom_valido_en_cada_version(tmp_path, version):
    datos = tmp_path / "r.json"
    datos.write_text(json.dumps(_caso()), encoding="utf-8")
    assert main(["reporte-eua", str(datos), "--salida", str(tmp_path / "out"), "--historial", str(tmp_path / "nohay"),
                 "--version-cbom", version]) == 0
    cbom = json.loads((tmp_path / "out" / "cbom.cdx.json").read_text(encoding="utf-8"))
    assert cbom["specVersion"] == version
    validar(cbom, version)
    assert f"CycloneDX {version}" in (tmp_path / "out" / "report-data.json").read_text(encoding="utf-8")


@pytest.mark.parametrize("version", VERSIONES)
def test_cbom_de_clienteprueba_valido_y_sin_codigo(version):
    """El CBOM real de ClientePrueba valida contra 1.6 y contra 1.7 (el de 1.7 se genera con la versión pedida) y no trae código."""
    doc = json.loads(CLIENTEPRUEBA.read_text(encoding="utf-8"))
    validar(doc, doc["specVersion"])          # el archivo guardado, tal cual
    from tepantli.cbom_campos import adaptar
    doc = adaptar(doc, version)                # el mismo contenido en cada versión
    validar(doc, version)
    texto = json.dumps(doc)
    for pista in ("def ", "import ", "BEGIN PRIVATE", "BEGIN RSA", "password", "snippet", "fragmento"):
        assert pista not in texto, pista
    # solo viajan ubicaciones (archivo y línea), nunca contenido
    for c in doc["components"]:
        for o in (c.get("evidence") or {}).get("occurrences", []):
            assert set(o) <= {"location", "line", "offset", "symbol", "additionalContext"}, o


@pytest.mark.parametrize("version", VERSIONES)
def test_unir_valida_en_cada_version(tmp_path, version):
    from tepantli.reportes import cbom_unir
    doc, estado = cbom_unir.unir_archivos([str(CLIENTEPRUEBA)], str(tmp_path / "u.cdx.json"), version=version)
    assert doc["specVersion"] == version and estado == "ok"
    validar(doc, version)


def test_los_esquemas_guardados_son_los_oficiales():
    """Los archivos de esquema 1.7 llevan el aviso de licencia y la carpeta trae el LICENSE Apache 2.0."""
    esquema = json.loads((DIR / "bom-1.7.schema.json").read_text(encoding="utf-8"))
    assert esquema["$id"] == "http://cyclonedx.org/schema/bom-1.7.schema.json"
    assert "Apache License 2.0" in esquema["$comment"]
    assert "Apache License" in (DIR / "LICENSE").read_text(encoding="utf-8")[:300]


@pytest.mark.parametrize("version", VERSIONES)
def test_cbom_del_codigo_no_lleva_el_texto_del_codigo(tmp_path, version):
    """R19.40: el CBOM (1.6 y 1.7) guarda solo ubicaciones (archivo y línea), nunca el texto del código ni secretos."""
    secreto = "CLAVE-SECRETA-DE-PRUEBA-123"
    (tmp_path / "a.py").write_text(f"from Crypto.PublicKey import RSA\nclave = '{secreto}'\nk = RSA.generate(2048)\n"
                                   "import hashlib\nhashlib.md5(clave)\n")
    cb = tmp_path / "c.cdx.json"
    main(["codigo", str(tmp_path), "--cbom", str(cb), "--version-cbom", version, "--incluir-fragmento"])
    texto = cb.read_text(encoding="utf-8")
    doc = json.loads(texto)
    assert doc["specVersion"] == version
    validar(doc, version)
    for prohibido in (secreto, "hashlib.md5(clave", "RSA.generate(2048)", "snippet", "fragmento"):
        assert prohibido not in texto, prohibido

