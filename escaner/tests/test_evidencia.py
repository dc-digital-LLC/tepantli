"""R35 (O-058, puntos #5 y #20): paquete «Evidencia para su auditor» y firma del manifiesto (ML-DSA/SLH-DSA o Ed25519)."""
from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import os
import pathlib
import re
import stat
import sys

import pytest

from tepantli import cli, verificar
from tepantli.reportes import evidencia, firma, manifiesto, textos

RAIZ = pathlib.Path(__file__).resolve().parents[2]
MUESTRA = RAIZ / "ventas" / "muestras" / "evidencia-auditor"


def _h(regla, nivel, alg, archivo=None, linea=None, objetivo=None, **extra):
    d = {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": alg, "explicacion_es": "x", "arreglo_es": "y"}
    if archivo:
        d["archivo"], d["linea"] = archivo, linea
    if objetivo:
        d["objetivo"] = objetivo
    d.update(extra)
    return d


ANTES = {"herramienta": "pqc-scan", "fecha": "2026-12-15T12:00:00+00:00", "tipo": "codigo", "objetivo": "demo",
         "hallazgos": [_h("PQC-RSA-001", "rojo", "RSA-2048", "app/pagos.py", 9, fragmento="SECRETO_DEL_CLIENTE = 1"),
                       _h("PQC-SHA1-001", "rojo", "SHA-1", "app/pagos.py", 14),
                       _h("PQC-IAC-001", "rojo", "TLS 1.0", "infra/nginx.conf", 9),
                       _h("PQC-ECC-001", "amarillo", "ECC P-256", objetivo="tienda.example:443"),
                       _h("PQC-PQ-001", "verde", "X25519MLKEM768", objetivo="tienda.example:443"),
                       _h("PQC-DEP-001", "amarillo", "=HYPERLINK(\"http://malo\")", "requirements.txt", 3)]}
DESPUES = {"fecha": "2026-12-15T13:00:00+00:00", "tipo": "codigo", "objetivo": "demo",
           "hallazgos": [_h("PQC-RSA-001", "rojo", "RSA-2048", "app/pagos.py", 11)]}   # la línea se movió: sigue


@pytest.fixture(autouse=True)
def _sin_liboqs(monkeypatch):
    monkeypatch.setenv(firma.SIN_LIBOQS, "1")


# ------------------------------------------------------------------ doble de liboqs (python oqs)
class _FirmaFalsa:
    """Doble de `oqs.Signature`: firma = sha256(publica + mensaje). Solo para probar el camino de liboqs."""

    def __init__(self, alg, secret_key=None):
        self.alg, self.sk = alg, secret_key

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def generate_keypair(self):
        self.sk = os.urandom(32)
        return hashlib.sha256(b"pub" + self.sk).digest()

    def export_secret_key(self):
        return self.sk

    def sign(self, m):
        return hashlib.sha256(hashlib.sha256(b"pub" + self.sk).digest() + m).digest() * 50   # tamaño de firma grande

    def verify(self, m, s, pub):
        return s == hashlib.sha256(pub + m).digest() * 50


class _OqsFalso:
    def __init__(self, algs=("ML-DSA-44", "ML-DSA-65", "SLH-DSA-SHA2-128s")):
        self.algs = algs
        self.Signature = _FirmaFalsa

    def get_enabled_sig_mechanisms(self):
        return self.algs


def _paquete(tmp_path, **kw) -> pathlib.Path:
    salida = tmp_path / "ev"
    evidencia.escribir_paquete([ANTES], salida, kw.pop("despues", [DESPUES]), fecha="2026-12-15T13:00:00+00:00", **kw)
    return salida


# ------------------------------------------------------------------ contenido
def test_cada_hallazgo_mapeado_a_las_cuatro_normas_y_clase():
    d = evidencia.construir([ANTES], [DESPUES], "2026-12-15")
    ids = [m["id"] for m in d["marcos"]]
    assert ids == ["PCI-DSS-12.3.3", "ISO-27001-A.8.24", "NIST-IR-8547", "CNSA-2.0"]
    clases = {f["algoritmo"]: f["clase"] for f in d["hallazgos"]}
    assert clases["RSA-2048"] == clases["ECC P-256"] == "cuantica"
    assert clases["SHA-1"] == clases["TLS 1.0"] == "debil_hoy"
    assert clases["X25519MLKEM768"] == "otro"
    for f in d["hallazgos"]:
        assert set(f["marcos"]) == set(ids) and all(v["es"] and v["en"] for v in f["marcos"].values())
    # antes y después: la línea movida no cuenta; lo demás ya no aparece
    estado = {f["algoritmo"]: f["despues"] for f in d["hallazgos"]}
    assert estado["RSA-2048"] == "sigue" and estado["SHA-1"] == "ya_no_aparece"
    assert d["totales"]["ya_no_aparecen"] == 5
    # sin escaneo posterior
    assert {f["despues"] for f in evidencia.construir([ANTES])["hallazgos"]} == {"sin_escaneo_posterior"}


def test_no_cubrimos_aviso_y_fuentes_por_confirmar():
    d = evidencia.construir([ANTES])
    assert len(d["no_cubrimos"]) >= 6 and all(x["es"] and x["en"] for x in d["no_cubrimos"])
    assert "no un certificado; confírmelo con su auditor" in d["aviso"]["es"]
    assert "not a certificate; confirm it with your auditor" in d["aviso"]["en"]
    nist = next(m for m in d["marcos"] if m["id"] == "NIST-IR-8547")
    # R39 (O-068): el final cubre todo tamaño; el texto ya no dice «por confirmar», la fuente sigue sin PDF oficial abierto.
    assert "cualquier tamaño" in nist["que_pide"]["es"] and "any approved size" in nist["que_pide"]["en"]
    assert "por confirmar" not in nist["que_pide"]["es"] and nist["estado_fuente"] == "por confirmar"
    assert all(m["estado_fuente"] in ("por confirmar", "verificada") for m in d["marcos"])


def test_sin_codigo_del_cliente(tmp_path):
    salida = _paquete(tmp_path)
    for p in salida.iterdir():
        t = p.read_text(encoding="utf-8")
        assert "SECRETO_DEL_CLIENTE" not in t and '"fragmento"' not in t and '"herramienta": "pqc-scan"' not in t, p.name


def test_csv_protegido_contra_formulas_y_en_dos_idiomas(tmp_path):
    salida = _paquete(tmp_path)
    for nombre, col in (("evidencia.csv", "algoritmo"), ("evidence.csv", "algorithm")):
        filas = list(csv.DictReader(io.StringIO((salida / nombre).read_text(encoding="utf-8-sig"))))
        assert len(filas) == len(ANTES["hallazgos"])
        assert any(f[col].startswith("'=") for f in filas)
        assert not any(f[col].startswith("=") for f in filas)
    en = (salida / "evidence.csv").read_text(encoding="utf-8-sig")
    assert "NIST IR 8547" in en and "still there" in en and "no longer appears" in en


def _sin_aviso(t: str) -> str:
    for a in list(evidencia.AVISO.values()) + list(firma.AVISO.values()):
        t = t.replace(a, "")
    return t


def test_sin_palabras_de_promesa(tmp_path):
    salida = _paquete(tmp_path)
    for nombre, idioma in (("RESUMEN.es.md", "es"), ("evidencia.csv", "es"), ("SUMMARY.en.md", "en"), ("evidence.csv", "en")):
        t = _sin_aviso((salida / nombre).read_text(encoding="utf-8"))
        rx = textos.PROHIBIDAS_ES if idioma == "es" else textos.PROHIBIDAS_EN
        assert not re.search(rx, t, re.I), (nombre, re.search(rx, t, re.I))
        assert not re.search(r"precio|price", t, re.I) and "clienteprueba" not in t.lower()


# ------------------------------------------------------------------ firma Ed25519 (sin liboqs)
def test_paquete_firmado_con_ed25519_y_verificar_lo_revisa(tmp_path):
    salida = _paquete(tmp_path)
    assert sorted(p.name for p in salida.iterdir()) == sorted(evidencia.ARCHIVOS)
    f = json.loads((salida / manifiesto.FIRMA).read_text(encoding="utf-8"))
    assert f["algoritmo"] == "Ed25519" and f["biblioteca"] == "cryptography" and f["postcuantica"] is False
    assert "NO es postcuántica" in (salida / "RESUMEN.es.md").read_text(encoding="utf-8")
    assert "NOT post-quantum" in (salida / "SUMMARY.en.md").read_text(encoding="utf-8")
    assert json.loads((salida / "evidencia.json").read_text(encoding="utf-8"))["firma"]["algoritmo"] == "Ed25519"
    r = verificar.comprobar(salida)
    assert r["ok"] and r["firma"]["estado"] == "valida" and not r["sobran"], r
    assert any("NO postcuántica" in m for m in verificar.mensajes(r, "es"))
    assert any("NOT post-quantum" in m for m in verificar.mensajes(r, "en"))
    # verificar-manifiesto tampoco ve la firma como «sobra»
    v = manifiesto.verificar(salida)
    assert not v["sobran"] and not v["cambiados"]


def test_manifiesto_rehecho_por_otro_rompe_la_firma(tmp_path):
    salida = _paquete(tmp_path)
    (salida / "evidencia.csv").write_text("cambiado", encoding="utf-8")
    manifiesto.escribir(salida)          # quien cambió el archivo rehace el manifiesto: las huellas coinciden...
    r = verificar.comprobar(salida)
    assert r["firma"]["estado"] == "invalida" and not r["ok"]    # ...pero la firma ya no


def test_firma_alterada_o_rota(tmp_path):
    salida = _paquete(tmp_path)
    p = salida / manifiesto.FIRMA
    d = json.loads(p.read_text(encoding="utf-8"))
    d["sha256_manifiesto"] = "0" * 64
    p.write_text(json.dumps(d), encoding="utf-8")
    assert verificar.comprobar(salida)["firma"]["estado"] == "invalida"
    p.write_text("{no es json", encoding="utf-8")
    r = verificar.comprobar(salida)
    assert r["firma"]["estado"] == "mala" and not r["ok"]


def test_zip_lleva_la_firma_y_se_revisa(tmp_path):
    salida = _paquete(tmp_path)
    z = manifiesto.escribir_zip(salida, tmp_path / "ev.zip")
    r = verificar.comprobar(z)
    assert r["ok"] and r["firma"]["estado"] == "valida"
    assert not manifiesto.verificar(z)["sobran"]


def test_llave_guardada_se_reusa_con_permisos_0600(tmp_path):
    llave = tmp_path / "llaves" / "firma.json"
    a = _paquete(tmp_path, llave_ruta=llave)
    h1 = json.loads((a / manifiesto.FIRMA).read_text(encoding="utf-8"))["huella_llave_publica"]
    if os.name == "posix":
        assert stat.S_IMODE(llave.stat().st_mode) == 0o600
    otra = tmp_path / "ev2"
    evidencia.escribir_paquete([ANTES], otra, llave_ruta=llave)
    d = json.loads((otra / manifiesto.FIRMA).read_text(encoding="utf-8"))
    assert d["huella_llave_publica"] == h1 and d["llave_de_un_uso"] is False
    assert "privada" not in (otra / manifiesto.FIRMA).read_text(encoding="utf-8")
    with pytest.raises(evidencia.ErrorEvidencia):
        evidencia.escribir_paquete([ANTES], tmp_path / "ev3", llave_ruta=tmp_path / "ev3" / "llave.json")


def test_carpeta_con_otros_archivos_se_rechaza(tmp_path):
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "otro.txt").write_text("x")
    with pytest.raises(evidencia.ErrorEvidencia):
        _paquete(tmp_path)


# ------------------------------------------------------------------ firma postcuántica con liboqs (doble)
def test_con_liboqs_firma_ml_dsa(tmp_path, monkeypatch):
    monkeypatch.setattr(firma, "detectar_liboqs", lambda: _OqsFalso())
    salida = _paquete(tmp_path)
    f = json.loads((salida / manifiesto.FIRMA).read_text(encoding="utf-8"))
    assert f["algoritmo"] == "ML-DSA-65" and f["familia"] == "ML-DSA" and f["biblioteca"] == "liboqs" and f["postcuantica"]
    assert "ML-DSA-65 (postcuántica" in (salida / "RESUMEN.es.md").read_text(encoding="utf-8")
    r = verificar.comprobar(salida)
    assert r["ok"] and r["firma"]["estado"] == "valida" and r["firma"]["postcuantica"]
    # quien revisa no tiene liboqs: no se puede revisar la firma, pero las huellas sí (no falla)
    monkeypatch.setattr(firma, "detectar_liboqs", lambda: None)
    r = verificar.comprobar(salida)
    assert r["ok"] and r["firma"]["estado"] == "sin_revisar" and r["firma"]["motivo"] == "sin_liboqs"
    assert any("liboqs no está instalado" in m for m in verificar.mensajes(r, "es"))
    # firma postcuántica alterada
    monkeypatch.setattr(firma, "detectar_liboqs", lambda: _OqsFalso())
    (salida / "evidencia.csv").write_text("cambiado", encoding="utf-8")
    manifiesto.escribir(salida)
    assert verificar.comprobar(salida)["firma"]["estado"] == "invalida"


def test_con_liboqs_sin_ml_dsa_usa_slh_dsa(tmp_path, monkeypatch):
    monkeypatch.setattr(firma, "detectar_liboqs", lambda: _OqsFalso(("SLH-DSA-SHA2-128s", "Falcon-512")))
    salida = _paquete(tmp_path)
    f = json.loads((salida / manifiesto.FIRMA).read_text(encoding="utf-8"))
    assert f["familia"] == "SLH-DSA" and f["postcuantica"]
    assert verificar.comprobar(salida)["firma"]["estado"] == "valida"


def test_firma_pq_sin_liboqs_falla_claro_y_ed25519_forzado(tmp_path, monkeypatch):
    with pytest.raises(evidencia.ErrorEvidencia) as e:
        _paquete(tmp_path, modo_firma="pq")
    assert "liboqs" in e.value.texto("es") and "liboqs" in e.value.texto("en")
    monkeypatch.setattr(firma, "detectar_liboqs", lambda: _OqsFalso())
    salida = _paquete(tmp_path, modo_firma="ed25519")
    assert json.loads((salida / manifiesto.FIRMA).read_text(encoding="utf-8"))["algoritmo"] == "Ed25519"


def test_no_importa_oqs_si_no_hay_biblioteca_liboqs(tmp_path, monkeypatch):
    """liboqs-python intenta bajar y compilar liboqs al importarse si no la encuentra: eso sería red. No se importa."""
    falso = tmp_path / "paquetes"
    falso.mkdir()
    marca = tmp_path / "importado"
    (falso / "oqs.py").write_text(f"open({str(marca)!r}, 'w').write('si')\nSignature = object\n"
                                  "def get_enabled_sig_mechanisms():\n    return ()\n")
    monkeypatch.delenv(firma.SIN_LIBOQS, raising=False)
    monkeypatch.syspath_prepend(str(falso))
    monkeypatch.delitem(sys.modules, "oqs", raising=False)
    monkeypatch.setenv("OQS_INSTALL_PATH", str(tmp_path / "no-hay"))
    monkeypatch.setattr(firma.ctypes.util, "find_library", lambda n: None)
    assert firma.detectar_liboqs() is None and not marca.exists()
    # con la biblioteca presente sí se carga (y aquí no trae algoritmos: se cae a Ed25519)
    lib = tmp_path / "no-hay" / "lib"
    lib.mkdir(parents=True)
    (lib / "liboqs.so").write_bytes(b"")
    assert firma.detectar_liboqs() is not None and marca.exists()
    assert firma.obtener_llave("auto").algoritmo == "Ed25519"
    monkeypatch.delitem(sys.modules, "oqs", raising=False)


# ------------------------------------------------------------------ comando
def _correr(argv, idioma="es"):
    sal, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(sal), contextlib.redirect_stderr(err):
        rc = cli.main(["--idioma", idioma, *argv])
    return rc, sal.getvalue() + err.getvalue()


def test_comando_evidencia(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(ANTES), encoding="utf-8")
    (tmp_path / "d.json").write_text(json.dumps(DESPUES), encoding="utf-8")
    rc, txt = _correr(["evidencia", str(tmp_path / "a.json"), "--despues", str(tmp_path / "d.json"),
                       "--salida", str(tmp_path / "ev")])
    assert rc == 0 and "Ed25519" in txt and "no un certificado" in txt
    rc, txt = _correr(["verificar", str(tmp_path / "ev")])
    assert rc == 0 and "Firma del manifiesto válida" in txt
    rc, txt = _correr(["evidencia", str(tmp_path / "a.json"), "--salida", str(tmp_path / "ev-en")], "en")
    assert rc == 0 and "not a certificate" in txt
    rc, txt = _correr(["evidencia", str(tmp_path / "no.json"), "--salida", str(tmp_path / "x")], "en")
    assert rc == 2 and "does not exist" in txt
    rc, txt = _correr(["evidencia", str(tmp_path / "no.json"), "--salida", str(tmp_path / "x")])
    assert rc == 2 and "No existe" in txt


# ------------------------------------------------------------------ muestra sobre la demo
def test_muestra_guardada_se_verifica():
    assert MUESTRA.is_dir(), "falta ventas/muestras/evidencia-auditor (regenerar con ventas/muestras/regenerar_evidencia.py)"
    r = verificar.comprobar(MUESTRA)
    assert r["ok"] and r["firma"]["estado"] == "valida", r
    for p in MUESTRA.iterdir():
        t = p.read_text(encoding="utf-8").lower()
        assert "clienteprueba" not in t and "/home/" not in t and "/tmp/" not in t and "precio" not in t, p.name
    d = json.loads((MUESTRA / "evidencia.json").read_text(encoding="utf-8"))
    assert d["totales"]["ya_no_aparecen"] > 0 and d["escaneos"][0]["objetivo"] == "tienda (demo)"


def test_muestra_al_dia(tmp_path):
    """La muestra se regenera igual (menos la llave de un solo uso de la firma)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("regenerar_evidencia", RAIZ / "ventas/muestras/regenerar_evidencia.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    nueva = mod.generar(tmp_path / "ev")
    rx = re.compile(r"sha256:[0-9a-f]{64}")
    for nombre in ("evidencia.csv", "evidence.csv", "RESUMEN.es.md", "SUMMARY.en.md", "evidencia.json"):
        a = rx.sub("H", (nueva / nombre).read_text(encoding="utf-8"))
        b = rx.sub("H", (MUESTRA / nombre).read_text(encoding="utf-8"))
        assert a == b, f"{nombre} cambió: regenera con python3 ventas/muestras/regenerar_evidencia.py"


# ------------------------------------------------------------------ R39 (O-070, R35.7)
def test_firma_valida_no_dice_que_hace_falta_una_firma(tmp_path):
    salida = _paquete(tmp_path)
    r = verificar.comprobar(salida)
    es, en = verificar.mensajes(r, "es"), verificar.mensajes(r, "en")
    assert any("coinciden con el manifiesto firmado" in m for m in es)
    assert any("match the signed manifest" in m for m in en)
    assert not any("hace falta una firma" in m for m in es) and not any("Proving origin takes" in m for m in en)


def test_firma_borrada_de_paquete_firmado_no_coincide(tmp_path):
    """evidencia.json (con huella en el manifiesto) dice que se firmó: si MANIFIESTO.firma.json ya no está, aviso fuerte y 1."""
    salida = _paquete(tmp_path)
    (salida / manifiesto.FIRMA).unlink()
    r = verificar.comprobar(salida)
    assert not r["ok"] and r["firma"]["estado"] == "falta" and r["firma"]["algoritmo"] == "Ed25519"
    assert any("ATENCIÓN: falta la firma" in m for m in verificar.mensajes(r, "es"))
    assert any("WARNING: the signature is missing" in m for m in verificar.mensajes(verificar.comprobar(salida, "en"), "en"))
    rc, txt = _correr(["verificar", str(salida)])
    assert rc == 1 and "ATENCIÓN" in txt and "NO coincide" in txt
    rc, txt = _correr(["verificar", str(salida), "--json"], "en")
    d = json.loads(txt)
    assert rc == 1 and d["ok"] is False and d["firma"]["estado"] == "falta"
    # una carpeta de reportes normal (sin firma declarada) sigue igual: sin aviso de firma
    otra = tmp_path / "otra"
    otra.mkdir()
    (otra / "a.txt").write_text("hola", encoding="utf-8")
    manifiesto.escribir(otra)
    r = verificar.comprobar(otra)
    assert r["ok"] and r["firma"] is None


_OQS_RUIDOSO = '''
import hashlib, logging
from sys import stdout
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)
logger.addHandler(logging.StreamHandler(stdout))
logger.info("liboqs-python faulthandler is disabled")
print("ruido al importar")


class Signature:
    def __init__(self, alg, secret_key=None):
        self.alg, self.sk = alg, secret_key

    def __enter__(self):
        logger.info("ruido al usar")
        print("ruido al usar")
        return self

    def __exit__(self, *a):
        return False

    def generate_keypair(self):
        self.sk = b"s" * 32
        return hashlib.sha256(self.sk).digest()

    def export_secret_key(self):
        return self.sk

    def sign(self, m):
        return hashlib.sha256(hashlib.sha256(self.sk).digest() + m).digest()

    def verify(self, m, s, pub):
        return s == hashlib.sha256(pub + m).digest()


def get_enabled_sig_mechanisms():
    logger.info("ruido al listar")
    return ("ML-DSA-65",)
'''


def test_salida_de_liboqs_python_no_ensucia_el_json(tmp_path, monkeypatch, capsys):
    """liboqs-python 0.17.0 escribe en stdout al importarse (oqs/oqs.py:52-65): `verificar --json` debe seguir siendo JSON."""
    import logging
    falso = tmp_path / "paquetes"
    falso.mkdir()
    (falso / "oqs.py").write_text(_OQS_RUIDOSO, encoding="utf-8")
    lib = tmp_path / "oqs-falso" / "lib"
    lib.mkdir(parents=True)
    (lib / "liboqs.so").write_bytes(b"")
    monkeypatch.delenv(firma.SIN_LIBOQS, raising=False)
    monkeypatch.setenv("OQS_INSTALL_PATH", str(tmp_path / "oqs-falso"))
    monkeypatch.syspath_prepend(str(falso))
    monkeypatch.delitem(sys.modules, "oqs", raising=False)
    try:
        salida = _paquete(tmp_path, modo_firma="pq")
        capsys.readouterr()
        rc = cli.main(["verificar", str(salida), "--json"])
        cap = capsys.readouterr()
        assert "ruido" not in cap.out + cap.err and "faulthandler" not in cap.out + cap.err
        d = json.loads(cap.out)
        assert rc == 0 and d["firma"]["estado"] == "valida" and d["firma"]["algoritmo"] == "ML-DSA-65"
        logging.getLogger("oqs").info("después")          # el manejador que oqs ató a stdout quedó callado
        assert capsys.readouterr().out == ""
    finally:
        logging.getLogger("oqs").handlers.clear()
        sys.modules.pop("oqs", None)


def test_con_liboqs_real_verificar_json_sigue_limpio(tmp_path):
    """Con liboqs de verdad (si está instalado): firma postcuántica real, `verificar --json` parseable, 1 bit cambiado da 1.
    Todo va en subprocesos (un Python limpio, sin los `oqs` falsos de otras pruebas). Nunca se baja ni compila liboqs."""
    import subprocess
    env = {k: v for k, v in os.environ.items() if k not in (firma.SIN_LIBOQS, "PQC_IDIOMA")}
    env["PYTHONPATH"] = os.pathsep.join([str(RAIZ / "escaner"), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    hay = subprocess.run([sys.executable, "-c", "import sys\nfrom tepantli.reportes import firma as f\no = f.detectar_liboqs()\n"
                          "sys.exit(0 if o is not None and f.elegir_algoritmo_pq(o) else 3)"],
                         env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, check=False)
    if hay.returncode != 0:
        pytest.skip("liboqs (módulo oqs de Python y su biblioteca) no está instalado en esta computadora; no se baja nada")
    (tmp_path / "a.json").write_text(json.dumps(ANTES), encoding="utf-8")

    def correr(*argv):
        p = subprocess.run([sys.executable, "-m", "tepantli", *argv], env=env, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=120, check=False)
        return p.returncode, p.stdout, p.stderr

    salida = tmp_path / "ev"
    rc, out, err = correr("evidencia", str(tmp_path / "a.json"), "--salida", str(salida), "--firma", "pq")
    assert rc == 0, err
    assert "faulthandler" not in out + err and "ML-DSA" in out
    rc, out, err = correr("verificar", str(salida), "--json")
    d = json.loads(out)
    assert rc == 0 and d["firma"]["estado"] == "valida" and d["firma"]["postcuantica"], d["firma"]
    assert "faulthandler" not in out + err
    p = salida / "evidencia.json"
    b = bytearray(p.read_bytes())
    b[len(b) // 2] ^= 0x01
    p.write_bytes(bytes(b))
    rc, out, _ = correr("verificar", str(salida), "--json")
    assert rc == 1 and json.loads(out)["ok"] is False
