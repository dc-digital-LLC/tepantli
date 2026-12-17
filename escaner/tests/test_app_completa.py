"""R12.2: recorre TODAS las páginas que genera `pqc-scan app` (ES y EN, un proyecto y varios) y revisa lo común."""
import json
import pathlib
import re

import pytest

from tepantli.cli import main
from tepantli.historial.textos import aviso

PROHIBIDAS = (r"\bcertificado\b|\bcumple\b|\bcumplimos\b|\bgarantizado\b|\bgarantizamos\b|"
              r"\bcertified\b|\bcompliant\b|\bcomplies\b|\bguaranteed\b")
AVISOS = {"es": r"no es una certificaci[oó]n ni garant[ií]a de cumplimiento legal",
          "en": r"not a certification or a guarantee of (legal|regulatory) compliance"}
EXTERNO = r"(?:href|src|action)=['\"]?(?:https?:)?//|(?<![\w-])src=|<link\b|\bfetch\(|XMLHttpRequest|sendBeacon|@import|url\(|<iframe|<script[^>]+src"
SENTINELA = "SENTINELA_9X"


def _repo(base: pathlib.Path, nombre: str, con_codigo=True) -> pathlib.Path:
    r = base / nombre
    r.mkdir(parents=True)
    (r / "app.py").write_text(f"# {SENTINELA}\nfrom Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n", encoding="utf-8")
    (r / "nginx.conf").write_text("server {\n listen 443 ssl;\n ssl_protocols TLSv1 TLSv1.2;\n}\n", encoding="utf-8")
    return r


def _historial(r: pathlib.Path, fecha: str, i: int):
    h = r / ".pqc" / "historial"
    h.mkdir(parents=True, exist_ok=True)
    sal = r / f"r{i}.json"
    assert main(["codigo", str(r), "--json", str(sal)]) in (0, 1)
    d = json.loads(sal.read_text(encoding="utf-8"))
    d["fecha"] = fecha
    if i == 0:      # el primer escaneo trae un problema más, para que haya avance
        d["hallazgos"] = d["hallazgos"] + [dict(d["hallazgos"][0], archivo="viejo.py")]
    (h / f"{fecha[:10]}.json").write_text(json.dumps(d), encoding="utf-8")
    sal.unlink()


@pytest.fixture(scope="module")
def mundo(tmp_path_factory):
    base = tmp_path_factory.mktemp("completa")
    r = _repo(base, "uno")
    _historial(r, "2026-10-01T10:00:00+00:00", 0)
    _historial(r, "2026-11-01T10:00:00+00:00", 1)
    pq = r / ".pqc"
    (pq / "seguimiento.json").write_text(json.dumps({"proveedores": {"banco": {
        "nombre": "Banco Ejemplo", "tipo": "banco", "semaforo": "amarillo", "estado_correo": "enviado",
        "fecha_enviado": "2026-11-02", "respuesta": "", "respuesta_estado": None, "proximo_recordatorio": None}}}), encoding="utf-8")
    (pq / "arreglos.json").write_text(json.dumps([{"archivo": str(r / "nginx.conf"), "fecha": "2026-11-03T10:00:00",
                                                    "tipo": "tls", "cambios": ["a"], "deshecho": False}]), encoding="utf-8")
    (pq / "plan.json").write_text(json.dumps({"activos": {"app.py": {"sensibilidad": 3}}}), encoding="utf-8")
    exc = base / "excepciones.json"
    exc.write_text(json.dumps({"PQC-TLS-012": {"motivo": "Espera al proveedor", "fecha": "2026-11-01",
                                               "aprobo_rol": "Dirección", "vence": "2027-12-30"}}), encoding="utf-8")
    otros = [_repo(base, "dos"), _repo(base, "tres")]
    for o in otros:
        _historial(o, "2026-11-05T10:00:00+00:00", 1)
    salidas = {}
    for idioma in ("es", "en"):
        s = base / f"app-{idioma}"
        assert main(["app", "--historial", str(pq / "historial"), "--seguimiento", str(pq / "seguimiento.json"),
                     "--arreglos", str(pq / "arreglos.json"), "--plan", str(pq / "plan.json"),
                     "--excepciones", str(exc), "--salida", str(s), "--idioma", idioma]) == 0
        e = base / f"emp-{idioma}"
        assert main(["app", "--proyectos", f"Tienda={r}", f"Facturación={otros[0]}", f"Interno={otros[1]}",
                     "--salida", str(e), "--idioma", idioma]) == 0
        salidas[(idioma, "app")], salidas[(idioma, "empresa")] = s, e
    return salidas


def _paginas(carpeta):
    return sorted(pathlib.Path(carpeta).rglob("*.html"))


def _casos(mundo):
    return [(k, p) for k, c in mundo.items() for p in _paginas(c)]


def test_hay_paginas(mundo):
    assert len(_casos(mundo)) >= 20
    for (idioma, tipo), c in mundo.items():
        assert (c / "index.html").exists()


def test_enlaces_relativos_existen(mundo):
    for (idioma, tipo), c in mundo.items():
        for pag in _paginas(c):
            t = pag.read_text(encoding="utf-8")
            for href in re.findall(r"href=['\"]([^'\"]+)['\"]", t):
                if href.startswith("#"):
                    assert f"id='{href[1:]}'" in t or f'id="{href[1:]}"' in t, f"{pag}: ancla {href}"
                    continue
                assert not re.match(r"[a-z]+:|//", href), f"{pag}: enlace externo {href}"
                assert (pag.parent / href.split("#")[0]).resolve().exists(), f"{pag.name} enlaza a {href}"


def test_lang_titulo_aviso(mundo):
    for (idioma, tipo), c in mundo.items():
        for pag in _paginas(c):
            t = pag.read_text(encoding="utf-8")
            m = re.search(r"<html[^>]*\blang=[\"'](\w+)[\"']", t)
            assert m, f"{pag}: sin lang"
            ti = re.search(r"<title>(.+?)</title>", t, re.S)
            assert ti and ti.group(1).strip(), f"{pag}: sin título"
            # la página del reporte en inglés (eua/) siempre es inglés; las demás siguen el idioma pedido
            esperado = "en" if "eua" in pag.parts else idioma
            assert m.group(1) == esperado, f"{pag}: lang {m.group(1)}"
            assert re.search(AVISOS[esperado], t, re.I), f"{pag}: falta el aviso fijo"
            assert "<h1" in t and ("<main" in t or "id='contenido'" in t), f"{pag}: sin h1/main"


def test_sin_recursos_externos_promesas_ni_codigo(mundo):
    for (idioma, tipo), c in mundo.items():
        for pag in _paginas(c):
            t = pag.read_text(encoding="utf-8")
            assert not re.search(EXTERNO, t), f"{pag}: recurso externo {re.search(EXTERNO, t).group(0)}"
            assert SENTINELA not in t, f"{pag}: trae código del cliente"
            assert "RSA.generate" not in t and "from Crypto" not in t, f"{pag}: trae código del cliente"
            limpio = t
            for a in ("es", "en"):
                limpio = re.sub(AVISOS[a], "", limpio, flags=re.I)
            limpio = re.sub(r"<style>.*?</style>", "", limpio, flags=re.S)
            m = re.search(PROHIBIDAS, limpio, re.I)
            assert not m, f"{pag}: promesa «{m.group(0)}»"
            visible = re.sub(r"<script.*?</script>", "", limpio, flags=re.S)
            assert not re.search(r"\$\s?\d|\bUSD\b|\bMXN\b", visible, re.I), f"{pag}: precio"


def test_mismo_texto_para_lo_mismo(mundo):
    """El aviso fijo, el semáforo y las etapas se escriben igual en todas las páginas de un idioma."""
    for idioma in ("es", "en"):
        textos = {}
        for tipo in ("app", "empresa"):
            for pag in _paginas(mundo[(idioma, tipo)]):
                if "eua" in pag.parts:
                    continue
                textos[pag] = pag.read_text(encoding="utf-8")
        # 1) aviso: una sola redacción
        redacciones = set()
        for t in textos.values():
            for m in re.finditer(AVISOS[idioma], t, re.I):
                ini = t.rfind(">", 0, m.start()) + 1
                redacciones.add(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", t[ini:m.end()])).strip().lower().split(". ")[-1])
        assert len(redacciones) == 1, redacciones
        # 2) etiquetas del semáforo: sin mezclar idiomas
        ajeno = r"\b(ROJO|AMARILLO|VERDE)\b" if idioma == "en" else r"\b(RED|YELLOW|GREEN)\b"
        for pag, t in textos.items():
            visible = re.sub(r"<style>.*?</style>|<script.*?</script>", "", t, flags=re.S)
            visible = re.sub(AVISOS["en"], "", visible, flags=re.I)
            assert not re.search(ajeno, re.sub(r"<[^>]+>", " ", visible)), f"{pag}: etiqueta de otro idioma"
        # 3) cada etapa tiene un solo nombre en todas las páginas del idioma
        nombres: dict[str, set] = {}
        for pag, t in textos.items():
            plano = re.sub(r"<[^>]+>", " ", t)
            for m in re.finditer(r"\b(S[0-4])\b\s*[:\-–—·]\s*([A-Za-zÁÉÍÓÚáéíóúñ][^.<|\n]{2,60}?)(?=\s{2,}|[.,;(|<\n]|$| Meta| Goal|\s—)", plano):
                nombres.setdefault(m.group(1), set()).add(re.sub(r"\s+", " ", m.group(2)).strip())
        assert nombres, f"{idioma}: no se encontró ninguna etapa"
        for sid, ns in nombres.items():
            assert len(ns) == 1, f"{idioma} {sid}: nombres distintos {ns}"
