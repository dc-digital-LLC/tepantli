"""La aceleración (R8.17) no cambia los resultados."""
import json
import re
from pathlib import Path

import pytest

from tepantli.codigo import escaner as E
from tepantli.codigo import iac

RAIZ = Path(__file__).resolve().parents[2]


def _clave(hs):
    return [(h.regla, h.nivel, h.algoritmo, h.archivo, h.linea, h.contexto) for h in hs]


def test_huellas_de_proyectos_publicos_guardadas():
    d = json.loads((RAIZ / "pruebas" / "rendimiento" / "proyectos.json").read_text(encoding="utf-8"))
    assert len(d["proyectos"]) == 4
    for p in d["proyectos"]:
        assert re.fullmatch(r"[0-9a-f]{64}", p["sha256"]) and p["hallazgos"] > 0 and p["licencia"]
        assert set(p) == {"proyecto", "licencia", "commit", "archivos_con_hallazgos", "hallazgos", "resumen", "sha256"}


def test_prefiltro_no_cambia_los_hallazgos():
    """Compara el escaneo con y sin el filtro por archivo, sobre archivos de texto del propio repo."""
    carpetas = [RAIZ / "pruebas" / "demo" / "tienda", RAIZ / "escaner" / "tepantli", RAIZ / "ci", RAIZ / "ejemplos"]
    archivos = [(a, r) for c in carpetas if c.exists() for a, r in E.iterar_archivos(c)]
    assert len(archivos) > 30
    try:
        E.PREFILTRO = False
        sin = {r: _clave(E.escanear_archivo(a, r)) for a, r in archivos}
        E.PREFILTRO = True
        con = {r: _clave(E.escanear_archivo(a, r)) for a, r in archivos}
    finally:
        E.PREFILTRO = True
    assert sin == con


def test_limpiar_comentarios_camino_rapido_igual_al_lento(monkeypatch):
    texto = "\n".join(['a = "x # y" # c', "b = 'q'", "plain", "/* a", "b */ c", "url = 'http://x' // z", "", "#!/bin/sh",
                       "=begin", "x", "=end", "k = v"] * 3)
    for estilo in ("hash", "tf", "php", "c"):
        rapido = iac.limpiar_comentarios(texto, estilo)
        iac._limpiar_comentarios.cache_clear()
        monkeypatch.setattr(iac, "_ESPECIALES", re.compile(r""))   # siempre camino lento
        lento = iac.limpiar_comentarios(texto, estilo)
        monkeypatch.undo()
        iac._limpiar_comentarios.cache_clear()
        assert rapido == lento, estilo


def test_limpiar_comentarios_devuelve_lista_nueva():
    a = iac.limpiar_comentarios("x # y\nz", "hash")
    a[0] = "cambiado"
    assert iac.limpiar_comentarios("x # y\nz", "hash")[0] == "x "


def _proyecto(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                           "k = rsa.generate_private_key(65537, 2048)\nimport hashlib\n"
                                           "h = hashlib.sha1(b'x')\n", encoding="utf-8")
    (tmp_path / "app" / "b.js").write_text("crypto.generateKeyPairSync('ec', {namedCurve: 'prime256v1'})\n", encoding="utf-8")
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.2;\n", encoding="utf-8")
    for i in range(12):
        (tmp_path / f"m{i}.py").write_text(f"x = {i}\n" + "# relleno\n" * 400, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("procesos", [2, 3])
def test_procesos_da_lo_mismo_y_en_el_mismo_orden(procesos, tmp_path):
    ruta = _proyecto(tmp_path)
    uno = E.escanear_ruta(ruta)
    varios = E.escanear_ruta(ruta, procesos=procesos)
    assert [h.a_dict() for h in uno] == [h.a_dict() for h in varios]
    assert uno


def test_limite_de_tamano_configurable(tmp_path):
    ruta = _proyecto(tmp_path)
    todo = E.escanear_ruta(ruta)
    nada = E.escanear_ruta(ruta, max_bytes=10)
    assert all(h.regla == "PQC-INFO-TAMANO" for h in nada) and nada
    assert E.MAX_BYTES == 2 * 1024 * 1024   # se restaura


# --- O-080: velocidad con repos grandes (datos sintéticos) ---------------------------------------------------

def test_filtrable_distingue_ancla_de_clase_negada():
    """`[^\\n]` no es un ancla (la regla se prueba en todo el archivo); `^x`, `x$` y `\\Z` sí lo son."""
    assert E._filtrable(re.compile(r"getInstance\s*\([^\n]*?,\s*\"DES\""))
    assert E._filtrable(re.compile(r"(?:a|b[^\n]{0,5})\bfoo\b"))
    assert not E._filtrable(re.compile(r"^foo"))
    assert not E._filtrable(re.compile(r"(?:x|y$)"))
    assert not E._filtrable(re.compile(r"(?=a)(?:b\Z)"))


def test_posiciones_de_literales_obligatorios():
    from tepantli.codigo import cribado
    c = cribado.Cribador("uno\ndos getInstance(\"DES\")\ntres\ngetInstance")
    pos = c.posiciones(re.compile(r"\bgetInstance\s*\("), 10)
    assert pos == [m.start() for m in re.finditer("getInstance", c.texto)]
    assert c.posiciones(re.compile(r"\bgetInstance\s*\("), 1) is None        # demasiadas apariciones: se busca completo
    assert c.posiciones(re.compile(r"\w+"), 10) is None                      # sin literal obligatorio


def test_archivo_grande_sintetico_da_lo_mismo_con_y_sin_filtro():
    """Un archivo Java grande con pocas líneas de cripto vieja: mismos hallazgos con el filtro y sin él."""
    cuerpo = ["    int x%d = compute(%d, \"nombre-%d\");" % (i, i, i) for i in range(4000)]
    cuerpo[100] = '    Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");'
    cuerpo[2500] = '    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");'
    cuerpo[3999] = '    MessageDigest d = MessageDigest.getInstance("MD5");'
    texto = "class A {\n  void f() {\n" + "\n".join(cuerpo) + "\n  }\n}\n"
    try:
        E.PREFILTRO = False
        sin = _clave(E.escanear_texto(texto, "src/A.java"))
        E.PREFILTRO = True
        con = _clave(E.escanear_texto(texto, "src/A.java"))
    finally:
        E.PREFILTRO = True
    assert sin == con
    assert {x[3:5] for x in con} >= {("src/A.java", 103), ("src/A.java", 2503), ("src/A.java", 4002)}
