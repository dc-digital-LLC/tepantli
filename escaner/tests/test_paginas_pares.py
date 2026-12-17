"""Cada página ES tiene su par EN con las mismas secciones, sin páginas huérfanas, y "Primeros pasos" usa comandos reales."""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

import pytest

PAGINA = pathlib.Path(__file__).resolve().parents[2] / "pagina"
PARES = {
    "guia-windows.html": "guide-windows.html",
    "guia-google-workspace.html": "guide-google-workspace.html",
    "guia-microsoft-365.html": "guide-microsoft-365.html",
    "guia-celulares.html": "guide-phones.html",
    "guia-banco.html": "guide-bank.html",
    "guia-efirma.html": "guide-efirma.html",
    "index.html": "index.html",
    "preguntas.html": "faq.html",
    "con-tu-ia.html": "with-your-ai.html",
    "como-leer-tu-reporte.html": "how-to-read-your-report.html",
    "glosario.html": "glossary.html",
    "guia-dueno.html": "owner-guide.html",
    "primeros-pasos.html": "getting-started.html",
    "privacidad.html": "privacy.html",
    "que-pedirle-al-programador.html": "what-to-ask-your-developer.html",
    "que-revisa.html": "what-we-scan.html",
}


def _t(ruta):
    return ruta.read_text(encoding="utf-8")


def test_todas_las_paginas_tienen_par_declarado():
    es = {p.name for p in PAGINA.glob("*.html")}
    en = {p.name for p in (PAGINA / "en").glob("*.html")}
    assert es == set(PARES), es ^ set(PARES)
    assert en == set(PARES.values()), en ^ set(PARES.values())


@pytest.mark.parametrize("es,en", PARES.items())
def test_mismo_numero_de_secciones(es, en):
    a = len(re.findall(r"<h2\b", _t(PAGINA / es)))
    b = len(re.findall(r"<h2\b", _t(PAGINA / "en" / en)))
    assert a == b, f"{es} tiene {a} h2 y en/{en} tiene {b}"


@pytest.mark.parametrize("es,en", PARES.items())
def test_par_se_enlaza_entre_si(es, en):
    assert f'href="en/{en}"' in _t(PAGINA / es)
    assert re.search(r'href="(\.\./)?' + re.escape(es) + '"', _t(PAGINA / "en" / en))


def test_sin_paginas_huerfanas():
    llms = _t(PAGINA / "llms.txt")
    for es, en in PARES.items():
        if es == "index.html":
            continue
        for ruta in (PAGINA / es, PAGINA / "en" / en):
            en_en = ruta.parent.name == "en"
            otras = [p for p in list(PAGINA.glob("*.html")) + list((PAGINA / "en").glob("*.html")) if p != ruta]
            # desde una página del mismo idioma se enlaza solo por nombre; desde la otra, con ../ o en/
            enlazada = any(f'href="{ruta.name}"' in _t(p) for p in otras if (p.parent.name == "en") == en_en)
            enlazada = enlazada or f"({'en/' if en_en else ''}{ruta.name})" in llms
            assert enlazada, f"{ruta.name} no tiene enlace desde otra página ni desde llms.txt"


def test_primeros_pasos_solo_comandos_reales():
    ayuda = subprocess.run([sys.executable, "-m", "tepantli", "--help"], capture_output=True, text=True, encoding="utf-8",
                           cwd=PAGINA.parent / "escaner").stdout
    reales = set(re.search(r"\{([a-z\-,]+)\}", ayuda).group(1).split(","))
    for ruta in (PAGINA / "primeros-pasos.html", PAGINA / "en" / "getting-started.html"):
        usados = set(re.findall(r"pqc-scan ([a-z][a-z\-]*)", _t(ruta)))
        assert usados and usados <= reales, usados - reales
        t = _t(ruta).lower()
        assert not re.search(r"https?://", t) and "<script" not in t and "$" not in t
        assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed|precio", t)
        assert "clienteprueba" not in t
        assert "no es una certificación" in t or "not a certification" in t
        for bandera in ("--lista", "--diff", "--dns", "--historial"):
            assert bandera in t


LISTA = [PAGINA / "que-pedirle-al-programador.html", PAGINA / "en" / "what-to-ask-your-developer.html"]


def test_lista_del_dueno_comandos_y_banderas_reales():
    ayuda = subprocess.run([sys.executable, "-m", "tepantli", "--help"], capture_output=True, text=True, encoding="utf-8",
                           cwd=PAGINA.parent / "escaner").stdout
    reales = set(re.search(r"\{([a-z\-,]+)\}", ayuda).group(1).split(","))
    comandos_md = (PAGINA.parent / "escaner" / "COMANDOS.md").read_text(encoding="utf-8")
    for ruta in LISTA:
        t = _t(ruta)
        usados = set(re.findall(r"pqc-scan ([a-z][a-z\-]*)", t))
        assert usados and usados <= reales, usados - reales
        assert 10 <= len(re.findall(r'<li class="card"', t.replace("><", ">\n<"))) <= 20
        for bandera in set(re.findall(r"(?<![\w-])(--[a-z][a-z\-]*)", re.sub(r"<[^>]+>", " ", re.sub(r"<style>.*?</style>", "", t, flags=re.S)))):
            if bandera in ("--no-verify",):  # bandera de git, no de pqc-scan
                continue
            assert bandera in comandos_md, f"{bandera} no aparece en COMANDOS.md"
        low = t.lower()
        assert not re.search(r"https?://|<script|<form|@import", low)
        assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
        assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", low)
        assert "clienteprueba" not in low
        assert "no es una certificación" in low or "not a certification" in low


def test_lista_del_dueno_enlazada():
    for ruta in (PAGINA / "index.html", PAGINA / "primeros-pasos.html"):
        assert "que-pedirle-al-programador.html" in _t(ruta)
    for ruta in (PAGINA / "en" / "index.html", PAGINA / "en" / "getting-started.html"):
        assert "what-to-ask-your-developer.html" in _t(ruta)
    llms = _t(PAGINA / "llms.txt")
    assert "(que-pedirle-al-programador.html)" in llms and "(en/what-to-ask-your-developer.html)" in llms


def test_gancho_en_lista_primeros_pasos_readme_y_notas():
    for ruta in LISTA + [PAGINA / "primeros-pasos.html", PAGINA / "en" / "getting-started.html"]:
        assert "pqc-scan gancho instalar" in _t(ruta), ruta.name
    raiz = PAGINA.parent
    for f in ("README.md", "CHANGELOG.md", "pagina/notas-0.1.md", "pagina/en/release-notes-0.1.md"):
        assert "pqc-scan gancho instalar" in (raiz / f).read_text(encoding="utf-8"), f


def test_notas_listan_todos_los_comandos_y_las_banderas_nuevas():
    ayuda = subprocess.run([sys.executable, "-m", "tepantli", "--help"], capture_output=True, text=True, encoding="utf-8",
                           cwd=PAGINA.parent / "escaner").stdout
    reales = set(re.search(r"\{([a-z\-,]+)\}", ayuda).group(1).split(","))
    for ruta in (PAGINA / "notas-0.1.md", PAGINA / "en" / "release-notes-0.1.md"):
        t = _t(ruta)
        faltan = [c for c in sorted(reales) if f"`pqc-scan {c}`" not in t]
        assert not faltan, f"{ruta.name} no lista: {faltan}"
        for bandera in ("--web", "--correo", "--reanudar", "--solo-lectura"):
            assert bandera in t, f"{ruta.name} no menciona {bandera}"
    raiz = PAGINA.parent
    readme = (raiz / "README.md").read_text(encoding="utf-8")
    for c in ("pqc-scan cbom", "pqc-scan junta", "pqc-scan verificar-manifiesto", "--web", "--correo"):
        assert c in readme, c


def test_documentos_al_dia_con_la_ronda_16():
    raiz = PAGINA.parent
    leer = lambda r: (raiz / r).read_text(encoding="utf-8")
    for f in ("CHANGELOG.md", "README.md", "pagina/notas-0.1.md", "pagina/en/release-notes-0.1.md"):
        t = leer(f)
        for clave in ("PQC-SIM", "MariaDB", "arreglos_servicios"):
            assert clave in t, f"{f} no menciona {clave}"
    assert "sarif" in leer("pagina/notas-0.1.md").lower() and "RDP" in leer("pagina/en/release-notes-0.1.md")
    for f in ("pagina/con-tu-ia.html", "pagina/en/with-your-ai.html"):
        t = leer(f)
        assert "arreglos_servicios" in t and "MariaDB" in t, f
    assert "MariaDB" in leer("escaner/tepantli/mcp/LEEME.md")
    for f in ("PRIVACIDAD.md", "pagina/privacidad.html", "pagina/en/privacy.html"):
        t = leer(f)
        assert "test_sarif.py::test_sin_texto_del_codigo" in t and "test_red_rdp_ftps.py" in t, f


def test_documentos_al_dia_con_la_ronda_18():
    raiz = PAGINA.parent
    leer = lambda r: (raiz / r).read_text(encoding="utf-8")
    for f in ("CHANGELOG.md", "README.md", "pagina/notas-0.1.md", "pagina/en/release-notes-0.1.md"):
        t = leer(f)
        for clave in ("KMS", "VPN", "PKI", "MQTT", "pqc-scan ci", "--zip", "arreglar java", "arreglar vpn"):
            assert clave in t, f"{f} no menciona {clave}"
    for f in ("pagina/primeros-pasos.html", "pagina/en/getting-started.html",
              "pagina/que-pedirle-al-programador.html", "pagina/en/what-to-ask-your-developer.html"):
        t = leer(f)
        assert "pqc-scan ci" in t or "app --zip" in t, f
    for f in ("pagina/primeros-pasos.html", "pagina/en/getting-started.html"):
        assert "pqc-scan ci --plantilla" in leer(f) and "arreglar vpn" in leer(f), f
    for f in ("PRIVACIDAD.md", "pagina/privacidad.html", "pagina/en/privacy.html"):
        t = leer(f)
        for c in ("test_ci.py::test_comando_imprime_y_no_escribe", "test_app_zip.py::test_nunca_empaqueta_historial_pqc_ni_codigo",
                  "test_red_servicios_tls.py::test_mqtt_amqp_kafka_reusan_la_revision_tls",
                  "test_migracion_vpn.py::test_flujo_pendientes", "test_panel_grande.py::test_datos_una_vez_y_sin_codigo"):
            assert c in t, f"{f} no cita {c}"
def _terminos(ruta):
    return re.findall(r"<dt><strong>(.*?)</strong></dt>", _t(ruta))


def test_glosario_pares_mismo_numero_y_orden_de_terminos():
    es = _t(PAGINA / "glosario.html")
    en = _t(PAGINA / "en" / "glossary.html")
    assert len(_terminos(PAGINA / "glosario.html")) == len(_terminos(PAGINA / "en" / "glossary.html")) >= 30
    # cada término lleva su liga y ambas versiones ligan a las mismas páginas pares, en el mismo orden
    ligas_es = re.findall(r'<dd[^>]*>.*?<a href="([^"]+)">', es)
    ligas_en = re.findall(r'<dd[^>]*>.*?<a href="([^"]+)">', en)
    assert len(ligas_es) == len(ligas_en) == len(_terminos(PAGINA / "glosario.html"))
    for a, b in zip(ligas_es, ligas_en):
        pa, _, fa = a.partition("#")
        pb, _, fb = b.partition("#")
        assert PARES[pa] == pb, (a, b)


@pytest.mark.parametrize("ruta", [PAGINA / "glosario.html", PAGINA / "en" / "glossary.html"], ids=lambda r: r.name)
def test_glosario_ligas_internas_validas(ruta):
    t = _t(ruta)
    for href in re.findall(r'href="([^"]+)"', t):
        assert not href.startswith(("http", "//")), href
        destino, _, ancla = href.partition("#")
        if not destino:
            assert f'id="{ancla}"' in t, href
            continue
        archivo = ruta.parent / destino
        assert archivo.is_file(), href
        if ancla:
            assert f'id="{ancla}"' in _t(archivo), href


def test_glosario_terminos_pedidos_y_sin_hechos_sin_fuente():
    es = _t(PAGINA / "glosario.html")
    en = _t(PAGINA / "en" / "glossary.html")
    for k in ("RSA", "Curvas elípticas", "ML-KEM", "ML-DSA", "SLH-DSA", "Híbrido", "TLS", "SSH", "Certificado digital", "CA y PKI",
              "KMS", "VPN", "e.firma", "CFDI", "PAC", "SBOM", "CBOM", "SARIF", "CNSA 2.0", "Cosechar ahora, descifrar después"):
        assert f"<strong>{k}</strong>" in es, k
    for k in ("Elliptic curves", "Hybrid", "Digital certificate", "CA and PKI", "KMS", "VPN", "SARIF", "CNSA 2.0", "Harvest now, decrypt later"):
        assert f"<strong>{k}</strong>" in en, k
    assert "por confirmar" in es and "to be confirmed" in en
    for t in (es, en):
        assert not re.search(r"\b(19|20)\d\d\b", re.sub(r"<style.*?</style>", "", t, flags=re.S)), "sin fechas sin fuente"


def test_glosario_enlazado_desde_menu_y_reportes_del_dueno():
    for f in ("index.html", "primeros-pasos.html", "que-pedirle-al-programador.html", "como-leer-tu-reporte.html"):
        assert "glosario.html" in _t(PAGINA / f), f
    for f in ("index.html", "getting-started.html", "what-to-ask-your-developer.html", "how-to-read-your-report.html"):
        assert "glossary.html" in _t(PAGINA / "en" / f), f


def test_documentos_al_dia_con_la_ronda_19():
    raiz = PAGINA.parent
    leer = lambda r: (raiz / r).read_text(encoding="utf-8")
    for f in ("CHANGELOG.md", "README.md", "pagina/notas-0.1.md", "pagina/en/release-notes-0.1.md"):
        t = leer(f)
        for clave in ("arreglar dependencias", "PQC-TLS-GRP", "--desde-nmap", "mldsa44-ed25519", "ML-KEM", "1.7", "plan_arreglo", "5 minutos" if "notas" in f else "arreglar dependencias"):
            assert clave in t, f"{f} no menciona {clave}"
    for f in ("pagina/primeros-pasos.html", "pagina/en/getting-started.html"):
        t = leer(f)
        for clave in ("arreglar dependencias", "--desde-nmap", "--llaves-host", "--cbom", "--version-cbom", "--idioma en", "PQC_IDIOMA"):
            assert clave in t, f"{f} no menciona {clave}"
    for f in ("pagina/que-pedirle-al-programador.html", "pagina/en/what-to-ask-your-developer.html"):
        assert "arreglar dependencias" in leer(f) and "--cbom" in leer(f), f
    for f in ("PRIVACIDAD.md", "pagina/privacidad.html", "pagina/en/privacy.html"):
        t = leer(f)
        for c in ("test_red_desde_nmap.py::test_cli_revisa_con_pausa_y_sin_correr_nmap",
                  "test_mcp_al_dia.py::test_sarif_sin_codigo_con_tope_y_sin_escribir",
                  "test_mcp_al_dia.py::test_se_listan_con_esquema_cerrado_y_sin_aplicar",
                  "test_mcp_2026.py::test_ninguna_herramienta_cambia_entre_epocas",
                  "test_mcp_2026.py::test_sin_red_ni_escritura_en_el_servidor_moderno",
                  "test_cbom_esquema.py::test_cbom_del_codigo_no_lleva_el_texto_del_codigo",
                  "test_cinco_minutos.py::test_la_guardia_de_sockets_bloquea_y_anota"):
            assert c in t, f"{f} no cita {c}"
    md = leer("PRIVACIDAD.md")
    for n in range(37, 42):
        assert f"| {n} |" in md
    # CHANGELOG ordenado: las rondas van de la más nueva a la más vieja y ningún renglón se repite
    ch = leer("CHANGELOG.md")
    rondas = [int(m) for m in re.findall(r"^### (?:Añadido|Cambiado) \(ronda (\d+)", ch, re.M)]
    assert rondas == sorted(rondas, reverse=True), rondas
    renglones = [l for l in ch.splitlines() if l.startswith("- ")]
    assert len(renglones) == len(set(renglones))



# ---------------------------------------------------------------- documentos en Markdown (ES/EN)
RAIZ = PAGINA.parent
# Documentos con su archivo par en inglés.
PARES_MD = {
    "escaner/README.md": "escaner/README.en.md",
    "escaner/LEEME-instalar.md": "escaner/LEEME-instalar.en.md",
    "PRIVACIDAD.md": "PRIVACIDAD.en.md",
    "pagina/notas-0.1.md": "pagina/en/release-notes-0.1.md",
}
# Documentos que llevan su versión en inglés dentro del mismo archivo, bajo un encabezado «(English)».
BILINGUES = ["README.md", "SECURITY.md", "CONTRIBUTING.md"]


def _md(rel):
    return (RAIZ / rel).read_text(encoding="utf-8")


@pytest.mark.parametrize("es,en", PARES_MD.items())
def test_documento_md_tiene_par_en_ingles(es, en):
    assert (RAIZ / es).is_file() and (RAIZ / en).is_file(), (es, en)
    assert len(_md(en).splitlines()) >= 20, f"{en} está casi vacío"


@pytest.mark.parametrize("es,en", [p for p in PARES_MD.items() if not p[1].startswith("pagina/")])
def test_par_md_se_enlaza_y_tiene_las_mismas_secciones(es, en):
    assert pathlib.PurePosixPath(es).name in _md(en), f"{en} no enlaza a {es}"
    # Las secciones principales (##) coinciden en número, salvo la tabla de reglas por lenguaje de escaner/README.
    a = len(re.findall(r"^## ", _md(es), re.M))
    b = len(re.findall(r"^## ", _md(en), re.M))
    assert a == b, f"{es} tiene {a} secciones y {en} tiene {b}"


@pytest.mark.parametrize("rel", BILINGUES)
def test_documento_bilingue_tiene_su_seccion_en_ingles(rel):
    t = _md(rel)
    assert re.search(r"^# .*\(English\)\s*$", t, re.M), f"{rel} no tiene su encabezado «(English)»"
    es, _, en = t.partition("(English)")
    assert len(en.splitlines()) >= 10 and len(es.splitlines()) >= 10


def test_privacidad_en_cita_las_mismas_pruebas_y_promesas():
    cita = re.compile(r"\b(test_[a-z_0-9]+\.py)::(test_[A-Za-z_0-9]+)")
    assert set(cita.findall(_md("PRIVACIDAD.en.md"))) == set(cita.findall(_md("PRIVACIDAD.md")))
    filas = lambda t: re.findall(r"^\| (\d+) \|", t, re.M)
    assert filas(_md("PRIVACIDAD.en.md")) == filas(_md("PRIVACIDAD.md"))
    assert "no test yet" in _md("PRIVACIDAD.en.md")


@pytest.mark.parametrize("rel", ["escaner/README.en.md", "escaner/LEEME-instalar.en.md", "PRIVACIDAD.en.md"])
def test_pares_md_sin_precios_promesas_ni_nombres_internos(rel):
    t = _md(rel)
    low = re.sub(r"`[^`]*`", "", t.lower())   # sin los nombres de pruebas y comandos entre comillas invertidas
    assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", low)
    assert "clienteprueba" not in low and "teclienteprueba" not in low and "ped" + "ro" not in low
    assert not re.search(r"\b(JEFE|REVISOR|DIRECTOR)\b", t)


def test_readme_de_un_minuto_arriba_sin_rondas_ni_terminos_internos():
    t = _md("README.md")
    # el bloque de 1 minuto va antes de cualquier detalle y trae el comando, lo que se ve, la privacidad y la instalación a publicar
    es = t.index("## En 1 minuto")
    assert es < t.index("## Tu código nunca sale de tu computadora") < t.index("## Instalar (un comando)")
    assert t.index("## In 1 minute") < t.index("## Your code never leaves your computer")
    bloque = t[es:t.index("## Tu código nunca sale")]
    for clave in ("bash instalar.sh pruebas/demo/tienda", "Qué vas a ver", "tu código nunca sale de tu computadora",
                  "pip install tepantli", "pipx install tepantli", "cuando se publique", "`tepantli` es el mismo comando"):
        assert clave in bloque, clave
    assert not re.search(r"^## (Novedades de la ronda|What is new in round)", t, re.M)
    assert not re.search(r"\b(JEFE|REVISOR|DIRECTOR|agentes?)\b", t)
    assert not re.search(r"\bronda \d|\bround \d", t, re.I)
    assert "ped" + "ro" not in t.lower()
    for ruta in list(PAGINA.glob("*.html")) + list((PAGINA / "en").glob("*.html")) + [PAGINA / "notas-0.1.md", PAGINA / "LEEME.md"]:
        assert not re.search(r"\b(JEFE|REVISOR|DIRECTOR)\b|Novedades de la ronda", ruta.read_text(encoding="utf-8")), ruta.name
