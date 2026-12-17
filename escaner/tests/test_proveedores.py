"""Pruebas de la detección de proveedores (tarea 2.2).

Usan la base inventada `tests/datos/proveedores-prueba.json`, no la real.
"""
from __future__ import annotations

import json
import pathlib
import socket

import pytest

from tepantli.cli import main
from tepantli.proveedores import cargar, desde_dict, detectar, nivel_de

AQUI = pathlib.Path(__file__).resolve().parent
BASE = AQUI / "datos" / "proveedores-prueba.json"
CLIENTEPRUEBA = AQUI.parents[1] / "pruebas" / "clienteprueba"


@pytest.fixture
def base():
    return cargar(BASE)


@pytest.fixture(autouse=True)
def sin_internet(monkeypatch):
    def prohibido(*a, **k):
        raise AssertionError("se intentó usar la red")
    for nombre in ("socket", "create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, nombre, prohibido)


def _por_id(res):
    return {h.evidencia["proveedor_id"]: h for h in res.hallazgos}


def _proyecto(tmp_path, archivos: dict[str, str]) -> pathlib.Path:
    raiz = tmp_path / "proyecto"
    for rel, texto in archivos.items():
        f = raiz / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(texto, encoding="utf-8")
    return raiz


# ------------------------------------------------------------------ base

def test_base_de_prueba_carga_y_baja_listo_sin_fuente(base):
    ids = {p.id: p for p in base.proveedores}
    assert len(ids) == 6
    assert ids["erp-ficticio"].estado_pq == "desconocido"
    assert any("erp-ficticio" in a for a in base.avisos)
    assert ids["correo-ficticio"].estado_pq == "listo"


def test_base_con_id_repetido_falla():
    with pytest.raises(ValueError):
        desde_dict({"proveedores": [{"id": "a", "nombre": "A"}, {"id": "a", "nombre": "B"}]})


def test_base_que_no_existe(tmp_path):
    with pytest.raises(FileNotFoundError):
        cargar(tmp_path / "no-hay.json")


def test_nivel_segun_leeme():
    assert nivel_de("listo", True, False) == "verde"
    assert nivel_de("en_camino", True, False) == "amarillo"
    assert nivel_de("sin_plan", True, False) == "rojo"
    assert nivel_de("desconocido", True, False) == "rojo"
    assert nivel_de("desconocido", False, False) == "amarillo"  # sin cripto vieja ligada
    assert nivel_de("sin_plan", True, True) == "amarillo"       # solo menciones: nunca rojo


# ------------------------------------------------------------------ carpeta

def test_dominio_en_codigo_con_rsa_cerca_sale_rojo(tmp_path, base):
    raiz = _proyecto(tmp_path, {
        "src/timbrar.py": (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "URL = 'https://api.pac-ficticio.example/v1/timbrar'\n"
            "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        ),
    })
    h = _por_id(detectar(base, carpeta=raiz))["pac-ficticio"]
    assert h.nivel == "rojo" and h.categoria == "proveedor" and h.algoritmo == "PAC Ficticio"
    ev = h.evidencia
    assert ev["tipo"] == "pac" and ev["estado_pq"] == "sin_plan" and ev["ligado_a_cripto_vieja"] is True
    assert {"archivo": "src/timbrar.py", "linea": 2, "por": "dominio"} in ev["pistas"]


def test_sin_cripto_vieja_sale_amarillo(tmp_path, base):
    raiz = _proyecto(tmp_path, {"src/cliente.py": "URL = 'https://api.pac-ficticio.example/v1'\n"})
    h = _por_id(detectar(base, carpeta=raiz))["pac-ficticio"]
    assert h.nivel == "amarillo" and h.evidencia["ligado_a_cripto_vieja"] is False


def test_rsa_en_la_misma_carpeta_cuenta_como_cerca(tmp_path, base):
    raiz = _proyecto(tmp_path, {
        "pagos/cliente.js": "const URL = 'https://api.pac-ficticio.example';\n",
        "pagos/firma.js": "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
    })
    assert _por_id(detectar(base, carpeta=raiz))["pac-ficticio"].nivel == "rojo"


@pytest.mark.parametrize("archivo, texto", [
    ("LICENSE", "Copyright (c) PAC Ficticio, https://pac-ficticio.example\n"),
    ("README.md", "Ver https://pac-ficticio.example para más datos.\n"),
    ("src/a.py", "# Documentación: https://pac-ficticio.example/docs/api\n"),
    ("src/a.js", "foo(); // ver https://pac-ficticio.example\n"),
    ("src/a.ts", "const DOCS = 'https://docs.pac-ficticio.example/guia';\n"),
    ("src/b.ts", "const AYUDA = 'https://pac-ficticio.example/ayuda/timbrado';\n"),
    ("src/c.py", "SOPORTE = 'soporte@pac-ficticio.example'\n"),
])
def test_menciones_son_pista_debil_y_no_bastan_para_rojo(tmp_path, base, archivo, texto):
    raiz = _proyecto(tmp_path, {
        archivo: texto,
        "src/rsa.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
    })
    h = _por_id(detectar(base, carpeta=raiz))["pac-ficticio"]
    assert [p["por"] for p in h.evidencia["pistas"]] == ["mención"]
    assert h.evidencia["solo_menciones"] is True
    assert h.nivel == "amarillo"


def test_dominios_parecidos_no_cuentan(tmp_path, base):
    raiz = _proyecto(tmp_path, {"src/a.py": (
        "A = 'https://notpac-ficticio.example'\n"
        "B = 'https://pac-ficticio.example.evil.test'\n"
    )})
    assert "pac-ficticio" not in _por_id(detectar(base, carpeta=raiz))


def test_subdominio_si_cuenta(tmp_path, base):
    raiz = _proyecto(tmp_path, {"config/prod.yaml": "pagos:\n  url: https://api.v2.banco-ficticio.example/spei\n"})
    h = _por_id(detectar(base, carpeta=raiz))["banco-ficticio"]
    assert h.evidencia["pistas"][0]["por"] == "dominio"
    assert h.nivel == "amarillo"  # en_camino


def test_env_example_y_terraform(tmp_path, base):
    raiz = _proyecto(tmp_path, {
        ".env.example": "SMTP_HOST=smtp.correo-ficticio.example\n",
        "infra/main.tf": 'resource "x" "y" {\n  endpoint = "s3.us-east-1.amazonaws.com"\n}\n',
    })
    res = _por_id(detectar(base, carpeta=raiz))
    assert res["correo-ficticio"].nivel == "verde"  # listo con fuente
    assert res["correo-ficticio"].evidencia["pistas"][0] == {"archivo": ".env.example", "linea": 1, "por": "dominio"}
    assert {"archivo": "infra/main.tf", "linea": 2, "por": "dominio"} in res["aws-prueba"].evidencia["pistas"]


def test_paquetes_en_manifiestos(tmp_path, base):
    raiz = _proyecto(tmp_path, {
        "package.json": json.dumps({"dependencies": {"pac-ficticio-sdk": "^2.0.0", "@aws-sdk/client-s3": "3"}}, indent=2),
        "requirements.txt": "banco-ficticio==1.2\nboto3>=1.30\n",
    })
    res = _por_id(detectar(base, carpeta=raiz))
    assert res["pac-ficticio"].evidencia["pistas"] == [{"archivo": "package.json", "linea": 3, "por": "paquete"}]
    assert {"archivo": "requirements.txt", "linea": 1, "por": "paquete"} in res["banco-ficticio"].evidencia["pistas"]
    assert {"archivo": "requirements.txt", "linea": 2, "por": "paquete"} in res["aws-prueba"].evidencia["pistas"]
    assert {"archivo": "package.json", "linea": 4, "por": "paquete"} in res["aws-prueba"].evidencia["pistas"]


def test_paquete_parecido_no_cuenta(tmp_path, base):
    raiz = _proyecto(tmp_path, {"requirements.txt": "banco-ficticio-extra==1.0\nmi-banco-ficticio==1\n"})
    assert "banco-ficticio" not in _por_id(detectar(base, carpeta=raiz))


def test_palabras_pista_camelcase_y_rutas(tmp_path, base):
    raiz = _proyecto(tmp_path, {
        "src/facturas/cfdi/csd.ts": "export function parseCfdi(x) { return x; }\n",
        "src/otro.ts": "const discsd = 1; const csdx = 2;\n",  # no son la palabra CSD
    })
    h = _por_id(detectar(base, carpeta=raiz))["sat-prueba"]
    pistas = h.evidencia["pistas"]
    assert {"archivo": "src/facturas/cfdi/csd.ts", "linea": 1, "por": "palabra"} in pistas
    assert {"archivo": "src/facturas/cfdi/csd.ts", "por": "ruta"} in pistas
    assert not any(p.get("archivo") == "src/otro.ts" for p in pistas)


def test_carpeta_sin_proveedores(tmp_path, base):
    raiz = _proyecto(tmp_path, {"src/a.py": "print('hola')\n"})
    res = detectar(base, carpeta=raiz)
    assert res.hallazgos == [] and res.tipo == "proveedores"


# ------------------------------------------------------------------ resultados de pqc-scan

def test_desde_resultados_de_red_y_certificados(base):
    red = {"tipo": "red", "objetivo": "api.banco-ficticio.example:443", "hallazgos": [
        {"regla": "PQC-TLS-001", "nivel": "rojo", "categoria": "tls", "algoritmo": "X25519",
         "objetivo": "api.banco-ficticio.example:443"},
        {"regla": "PQC-CERT-RSA-001", "nivel": "rojo", "categoria": "certificado", "algoritmo": "RSA-2048",
         "objetivo": "mi-tienda.test:443",
         "evidencia": {"sujeto": "CN=mi-tienda.test", "emisor": "CN=CA de PAC Ficticio, O=pac-ficticio.example"}},
    ]}
    res = _por_id(detectar(base, resultados=[red]))
    assert res["banco-ficticio"].evidencia["pistas"] == [{"por": "red", "objetivo": "api.banco-ficticio.example:443"}]
    assert res["banco-ficticio"].evidencia["ligado_a_cripto_vieja"] is True
    assert res["banco-ficticio"].nivel == "amarillo"  # en_camino
    pac = res["pac-ficticio"]
    assert pac.evidencia["pistas"] == [{"por": "certificado", "objetivo": "mi-tienda.test:443"}]
    assert pac.nivel == "rojo"


def test_clienteprueba_detecta_sat_y_aws():
    """Prueba con ClientePrueba: rutas cfdi/csd -> SAT por palabras; ALB -> AWS (hallazgo manual)."""
    base = cargar(BASE)
    resultados = [json.loads((CLIENTEPRUEBA / n).read_text(encoding="utf-8"))
                  for n in ("2026-12-11-codigo.json", "2026-12-11-manual.json")]
    res = _por_id(detectar(base, resultados=resultados))
    assert set(res) == {"sat-prueba", "aws-prueba"}
    sat, aws = res["sat-prueba"], res["aws-prueba"]
    assert sat.nivel == "rojo" and sat.evidencia["ligado_a_cripto_vieja"]
    archivos = {p["archivo"] for p in sat.evidencia["pistas"]}
    assert "packages/connectors/src/cfdi/csd.ts" in archivos
    assert "modules/cfdi/src/actions/common.ts" in archivos
    assert not any("closing-invoices" in a or "drill" in a for a in archivos)
    assert aws.nivel == "rojo" and aws.evidencia["ligado_a_cripto_vieja"]
    assert aws.evidencia["pistas"] == [{"archivo": "infra/terraform/aws/alb.tf", "linea": 55, "por": "ruta"}]


# ------------------------------------------------------------------ CLI

def test_cli_proveedores_clienteprueba(tmp_path, capsys):
    salida = tmp_path / "prov.json"
    rc = main(["proveedores", "--resultados", str(CLIENTEPRUEBA / "2026-12-11-codigo.json"),
               str(CLIENTEPRUEBA / "2026-12-11-manual.json"), "--base", str(BASE), "--json", str(salida)])
    assert rc == 0  # por defecto no falla: es informativo
    datos = json.loads(salida.read_text(encoding="utf-8"))
    assert datos["tipo"] == "proveedores" and datos["resumen"]["rojo"] == 2
    for h in datos["hallazgos"]:
        assert h["categoria"] == "proveedor"
        assert {"proveedor_id", "tipo", "estado_pq", "pistas", "ligado_a_cripto_vieja"} <= set(h["evidencia"])
    assert "SAT (dato de prueba)" in capsys.readouterr().out


def test_cli_carpeta_y_falla_en(tmp_path):
    raiz = _proyecto(tmp_path, {"app.py": (
        "URL = 'https://api.pac-ficticio.example'\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")})
    assert main(["proveedores", str(raiz), "--base", str(BASE), "--falla-en", "rojo"]) == 1
    assert main(["proveedores", str(raiz), "--base", str(BASE)]) == 0


def test_cli_sin_nada_o_sin_base(tmp_path):
    assert main(["proveedores", "--base", str(BASE)]) == 2
    assert main(["proveedores", str(tmp_path), "--base", str(tmp_path / "no.json")]) == 2
