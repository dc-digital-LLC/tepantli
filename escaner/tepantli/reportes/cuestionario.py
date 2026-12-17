"""`pqc-scan cuestionario`: respuestas para el cuestionario de seguridad (R21.6).

Responde unas 12 preguntas genéricas sobre cifrado (las que suelen mandar clientes grandes, aseguradoras y auditores)
solo con lo que encontró el escaneo. Cada respuesta es Sí, No, Parcial o «No lo sabemos», lleva una frase sencilla y cita
de dónde sale (reglas del escáner y lugares; nunca código). Lo que el escaneo no puede saber se dice así, con qué revisar.
Se genera en la computadora del cliente, sin red, y nunca se manda sola. No promete nada: es inventario y plan.
Salidas: Markdown y HTML imprimible (sin recursos externos), en español e inglés. Solo biblioteca estándar.
"""
from __future__ import annotations

import datetime as _dt
import html
import re
import sys

from ..texto_seguro import blindar_md
from . import imprimir as _imprimir
from . import plan as _plan
from . import proveedores as _prov
from . import textos as _tx

_T = _tx.CUESTIONARIO
MAX_LUGARES = 3
MAX_LISTA = 6
DIAS_VENCE = 30
DIAS_VIEJO = 180
MIN_FECHAS = 3          # con menos fechas de escaneo no se puede hablar de «periódica»
ORDEN = ("inventario", "tls", "rsa_corta", "hash", "roto", "cuantica", "hibrido", "plan", "proveedores",
         "frecuencia", "vencimientos", "dependencias")

_RX_RSA = re.compile(r"RSA[- ]?(\d{3,5})", re.I)
_REGLAS_TLS_MALO = ("PQC-TLS-VER-001", "PQC-TLS-VER-003", "PQC-TLS-PLANO-001", "PQC-TLS-FTP-001", "PQC-CLOUD-002")
_FAMILIAS_CUANTICAS = ("RSA", "ECC", "DH", "DSA", "JWT", "JWTC", "SCR")


def _regla(h: dict) -> str:
    return str(h.get("regla") or "")


def _fam(h: dict) -> str:
    return _plan.familia(_regla(h))


def _produccion(h: dict) -> bool:
    return h.get("contexto", "produccion") == "produccion"


def _rsa_corta(h: dict) -> bool:
    if _regla(h) == "PQC-RSA-002":
        return True
    if _regla(h) in ("PQC-CERT-RSA-001", "PQC-SSH-HOSTKEY-001", "PQC-SCR-001", "PQC-SCR-003") or h.get("categoria") == "certificado":
        m = _RX_RSA.search(str(h.get("algoritmo") or ""))
        return bool(m) and int(m.group(1)) < 2048
    return False


def _es_hash(h: dict) -> bool:
    return _fam(h) in ("MD5", "SHA1") or _regla(h) == "PQC-CERT-HASH-001"


def _es_roto(h: dict) -> bool:
    return _regla(h) in ("PQC-SIM-001", "PQC-SIM-002", "PQC-SIM-003", "PQC-SIM-004")


def _es_cuantico(h: dict) -> bool:
    if h.get("nivel") == "verde":
        return False
    return _fam(h) in _FAMILIAS_CUANTICAS or _regla(h) in (
        "PQC-CERT-RSA-001", "PQC-CERT-EC-001", "PQC-CERT-DSA-001", "PQC-SSH-KEX-002",
        "PQC-SSH-HOSTKEY-001", "PQC-SSH-HOSTKEY-002", "PQC-SSH-HOSTKEY-003")


def _es_dep(h: dict) -> bool:
    return _fam(h) == "DEP" and h.get("nivel") != "verde"


def _lugar(h: dict) -> str:
    return _plan.donde(h)


def _fuente(hs: list[dict]) -> list[str]:
    """«PQC-XXX ×n (lugar, lugar)» por regla, ordenado; solo rutas y líneas, nunca código."""
    por: dict[str, list[str]] = {}
    for h in hs:
        por.setdefault(_regla(h), []).append(_lugar(h))
    out = []
    for r in sorted(por):
        lugares = [x for x in dict.fromkeys(por[r]) if x][:MAX_LUGARES]
        txt = f"{r} ×{len(por[r])}"
        if lugares:
            txt += f" ({', '.join(lugares)})"
        out.append(txt)
    return out


def _lista(nombres) -> str:
    n = sorted({str(x) for x in nombres if x})
    return ", ".join(n[:MAX_LISTA]) + (", …" if len(n) > MAX_LISTA else "")


class _Ctx:
    """Qué cubre el escaneo y los hallazgos ya unidos (sin proveedores)."""

    def __init__(self, resultados: list[dict], idioma: str):
        self.t = _T[idioma]
        self.idioma = idioma
        self.fechas: dict[str, str] = {}
        for r in resultados:
            tipo = r.get("tipo") if r.get("tipo") in self.t["ambitos"] else None
            if tipo is None:
                continue
            f = str(r.get("fecha") or "")[:10]
            if f > self.fechas.get(tipo, ""):
                self.fechas[tipo] = f
            else:
                self.fechas.setdefault(tipo, f)
        self.hs = [h for h in _plan.juntar(resultados) if h.get("categoria") != "proveedor"]
        self.prod = [h for h in self.hs if _produccion(h)]
        self.otros = [h for h in self.hs if not _produccion(h)]

    def cubre(self, *tipos: str) -> list[str]:
        return [x for x in tipos if x in self.fechas]

    def ambito(self, tipos: list[str]) -> str:
        return ", ".join(self.t["ambitos"][x] for x in tipos)

    def escaneos(self, tipos: list[str]) -> list[str]:
        return [self.t["escaneo_de"].format(ambito=self.t["ambitos"][x], fecha=self.fechas[x] or "?") for x in tipos]


_RX_ROTULO = re.compile(r"^(?:S[ií]|No|Parcial|Yes|Partial):\s*")


def _cuerpo(frase: str, resp: str, t: dict) -> str:
    """La frase sin el rótulo con que empieza (el rótulo se dibuja aparte, en negrita)."""
    if resp == "nose":
        i = frase.find(": ")
        return frase[i + 2:].capitalize() if i >= 0 else ""
    x = _RX_ROTULO.sub("", frase, count=1)
    return x[:1].upper() + x[1:]


def _r(idq: str, resp: str, frase: str, fuentes: list[str], t: dict) -> dict:
    q = t["q"][idq]
    if resp == "nose":
        fuentes = []
    return {"id": idq, "pregunta": q["pregunta"], "respuesta": resp, "etiqueta": t["resp"][resp],
            "frase": frase, "cuerpo": _cuerpo(frase, resp, t), "fuentes": fuentes, "revisar": q["revisar"] if resp in ("nose", "parcial") else ""}


def _nose(idq: str, t: dict) -> dict:
    q = t["q"][idq]
    return _r(idq, "nose", q.get("nose", t["nose"]), [], t)


def _tipica(idq: str, c: _Ctx, pred, tipos: tuple[str, ...], lista=None) -> dict:
    """Patrón común: Sí si hay en producción; No si se revisó y no hay; No lo sabemos si no se revisó."""
    t, q = c.t, c.t["q"][idq]
    malos = [h for h in c.prod if pred(h)]
    otros = [h for h in c.otros if pred(h)]
    cub = c.cubre(*tipos)
    if malos:
        extra = {"lista": lista(malos) if lista else ""}
        return _r(idq, "si", q["si"].format(n=len(malos), ambito=c.ambito(cub), **extra), _fuente(malos), t)
    if otros:
        return _r(idq, "no", q["no_ejemplos"].format(n=len(otros)), _fuente(otros), t)
    if cub:
        return _r(idq, "no", q["no"].format(ambito=c.ambito(cub)), c.escaneos(cub), t)
    return _nose(idq, t)


def _q_inventario(c: _Ctx) -> dict:
    t, q = c.t, c.t["q"]["inventario"]
    cub = c.cubre("codigo", "red", "sbom")
    if not cub:
        return _nose("inventario", t)
    fuentes = c.escaneos(cub)
    n = len(c.hs)
    if not n:
        return _r("inventario", "no", q["no"].format(ambito=c.ambito(cub)), fuentes, t)
    if "codigo" in cub and "red" in cub:
        return _r("inventario", "si", q["si"].format(ambito=c.ambito(cub), n=n), fuentes, t)
    falta = c.ambito(["red"] if "red" not in cub else ["codigo"])
    return _r("inventario", "parcial", q["parcial"].format(ambito=c.ambito(cub), falta=falta), fuentes, t)


def _q_tls(c: _Ctx) -> dict:
    t, q = c.t, c.t["q"]["tls"]
    hosts: dict[str, set] = {}
    for h in c.prod:
        r = _regla(h)
        if r in _REGLAS_TLS_MALO or r.startswith(("PQC-TLS-VER-", "PQC-TLS-KEX-")):
            clave = h.get("objetivo") or h.get("archivo") or "?"
            hosts.setdefault(clave, set()).add(r)
    if not hosts:
        return _nose("tls", t)
    malos = {k for k, v in hosts.items() if v & set(_REGLAS_TLS_MALO)}
    verificados = {k for k, v in hosts.items() if "PQC-TLS-VER-005" in v and k not in malos}
    de = len(hosts)
    fuentes = _fuente([h for h in c.prod if _regla(h) in _REGLAS_TLS_MALO or _regla(h) == "PQC-TLS-VER-005"])
    if not fuentes:
        fuentes = _fuente([h for h in c.prod if _regla(h).startswith(("PQC-TLS-VER-", "PQC-TLS-KEX-"))])
    if malos:
        resp = "no" if len(malos) == de else "parcial"
        return _r("tls", resp, q[resp].format(n=len(malos), de=de, falta=de - len(malos) - len(verificados)), fuentes, t)
    if len(verificados) == de:
        return _r("tls", "si", q["si"].format(de=de), fuentes, t)
    return _r("tls", "parcial", q["parcial"].format(n=0, de=de, falta=de - len(verificados)), fuentes, t)


def _q_hibrido(c: _Ctx) -> dict:
    t, q = c.t, c.t["q"]["hibrido"]
    hs = [h for h in c.prod if _regla(h).startswith("PQC-TLS-KEX-")]
    hosts: dict[str, bool] = {}
    for h in hs:
        k = h.get("objetivo") or h.get("archivo") or "?"
        hosts[k] = hosts.get(k, False) or _regla(h) == "PQC-TLS-KEX-001"
    if not hosts:
        return _nose("hibrido", t)
    ok, de = sum(hosts.values()), len(hosts)
    resp = "si" if ok == de else "no" if ok == 0 else "parcial"
    return _r("hibrido", resp, q[resp].format(n=ok, de=de), _fuente(hs), t)


def _q_plan(c: _Ctx, resultados: list[dict], plan: dict | None) -> dict:
    t, q = c.t, c.t["q"]["plan"]
    if not resultados:
        return _nose("plan", t)
    an = _plan.analizar(resultados, None, plan)
    fuentes = [f"{e['id']}: {str(e['target_date'])[:10]}" for e in an["etapas"]]
    resp = "si" if plan else "parcial"
    return _r("plan", resp, q[resp], (["plan.json"] if plan else []) + fuentes, t)


def _q_proveedores(c: _Ctx, resultados: list[dict], provs: list[dict] | None) -> dict:
    t, q = c.t, c.t["q"]["proveedores"]
    fichas = list(provs) if provs is not None else _prov.proveedores_de(resultados)
    if not fichas:
        return _nose("proveedores", t)
    sin = [p for p in fichas if p.get("estado") != "listo"]
    fuentes = ["PQC-PROV-001: " + _lista(p["id"] for p in fichas)]
    if sin:
        return _r("proveedores", "si", q["si"].format(n=len(sin), lista=_tx.neutralizar(_lista(p["nombre"] for p in sin), c.idioma)),
                  fuentes, t)
    return _r("proveedores", "no", q["no"].format(de=len(fichas)), fuentes, t)


def _q_frecuencia(c: _Ctx, historial: list[dict] | None, resultados: list[dict]) -> dict:
    t, q = c.t, c.t["q"]["frecuencia"]
    fechas = sorted({str(e.get("fecha") or "")[:10] for e in (historial or []) if e.get("fecha")}
                    | {str(r.get("fecha") or "")[:10] for r in resultados if r.get("fecha")})
    fechas = [f for f in fechas if f]
    if not fechas:
        return _nose("frecuencia", t)
    ultimo = fechas[-1]
    fuentes = [f"{len(fechas)} · {ultimo}"] if len(fechas) == 1 else [f"{len(fechas)} · {fechas[0]} → {ultimo}"]
    if len(fechas) < MIN_FECHAS:
        return _r("frecuencia", "parcial", q["parcial"].format(motivo=q["motivo_uno"].format(n=len(fechas), ultimo=ultimo)), fuentes, t)
    d = [_dt.date.fromisoformat(f) for f in fechas]
    dias = round(sum((b - a).days for a, b in zip(d, d[1:])) / (len(d) - 1))
    actual = max(str(r.get("fecha") or "")[:10] for r in resultados) if resultados else ultimo
    hist = [str(e.get("fecha") or "")[:10] for e in (historial or []) if e.get("fecha")]
    if hist and actual and (_dt.date.fromisoformat(actual) - _dt.date.fromisoformat(max(hist))).days > DIAS_VIEJO:
        return _r("frecuencia", "parcial", q["parcial"].format(motivo=q["motivo_viejo"].format(ultimo=max(hist))), fuentes, t)
    return _r("frecuencia", "si", q["si"].format(n=len(fechas), ultimo=ultimo, dias=dias), fuentes, t)


def _q_vencimientos(c: _Ctx) -> dict:
    t, q = c.t, c.t["q"]["vencimientos"]
    leidas, malas = [], []
    for h in c.prod:
        dias = (h.get("evidencia") or {}).get("dias_restantes")
        if h.get("categoria") == "certificado" and isinstance(dias, (int, float)) and not isinstance(dias, bool):
            leidas.append(h)
            if dias <= DIAS_VENCE:
                malas.append(h)
        elif _regla(h) in ("PQC-ALM-VENC-001", "PQC-ALM-VENC-002"):
            leidas.append(h)
            malas.append(h)
    if malas:
        return _r("vencimientos", "si", q["si"].format(n=len(malas)), _fuente(malas), t)
    if leidas:
        return _r("vencimientos", "no", q["no"].format(de=len(leidas)), _fuente(leidas), t)
    return _nose("vencimientos", t)


def datos(resultados: list[dict], plan: dict | None = None, proveedores: list[dict] | None = None,
          historial: list[dict] | None = None, idioma: str = "es") -> dict:
    """Las 12 respuestas. `proveedores`: fichas de `proveedores_de` (si no, salen de los mismos resultados)."""
    if idioma not in _T:
        raise ValueError("idioma debe ser 'es' o 'en'")
    c = _Ctx(resultados, idioma)
    t = c.t
    cod_red = ("codigo", "red")
    resp = {
        "inventario": _q_inventario(c),
        "tls": _q_tls(c),
        "rsa_corta": _tipica("rsa_corta", c, _rsa_corta, cod_red),
        "hash": _tipica("hash", c, _es_hash, cod_red),
        "roto": _tipica("roto", c, _es_roto, ("codigo",),
                        lista=lambda hs: _lista(h.get("algoritmo") for h in hs)),
        "cuantica": _tipica("cuantica", c, _es_cuantico, cod_red,
                            lista=lambda hs: _lista(_tx.nombre_familia(_fam(h), idioma) for h in hs)),
        "hibrido": _q_hibrido(c),
        "plan": _q_plan(c, resultados, plan),
        "proveedores": _q_proveedores(c, resultados, proveedores),
        "frecuencia": _q_frecuencia(c, historial, resultados),
        "vencimientos": _q_vencimientos(c),
        "dependencias": _tipica("dependencias", c, _es_dep, ("codigo", "sbom")),
    }
    lista = [resp[k] for k in ORDEN]
    cuenta = {k: sum(1 for r in lista if r["respuesta"] == k) for k in ("si", "no", "parcial", "nose")}
    fechas = [r.get("fecha") for r in resultados if r.get("fecha")]
    fecha = max(str(f)[:10] for f in fechas) if fechas else ""
    return {"idioma": idioma, "titulo": t["titulo"], "fecha": fecha, "respuestas": lista, "cuenta": cuenta,
            "escaneos": c.escaneos(list(c.fechas)), "aviso": _tx.AVISO["resumen"][idioma]}


def _rotulo(r: dict, t: dict) -> str:
    return t["nose"] if r["respuesta"] == "nose" else r["etiqueta"] + "."


# --- Markdown -------------------------------------------------------------------------------------------------
def a_markdown(d: dict) -> str:
    t = _T[d["idioma"]]
    L = [f"# {t['titulo']}", "", f"_{t['subtitulo']}_", "", f"> {d['aviso']}", "", t["uso"], ""]
    L.append(f"**{t['escaneado']}:** " + ("; ".join(blindar_md(x) for x in d["escaneos"]) if d["escaneos"] else t["sin_escaneos"]))
    L += ["", t["conteo"].format(**d["cuenta"]), ""]
    for i, r in enumerate(d["respuestas"], 1):
        L += [f"## {i}. {blindar_md(r['pregunta'])}", "", f"**{t['respuesta']}: {_rotulo(r, t)}** {blindar_md(r['cuerpo'])}".rstrip(), "",
              f"- {t['fuente']}: " + (blindar_md("; ".join(r["fuentes"])) if r["fuentes"] else t["sin_fuente"])]
        if r["revisar"]:
            L.append(f"- {t['revisar']}: {blindar_md(r['revisar'])}")
        L.append("")
    L += ["---", d["aviso"], ""]
    return "\n".join(L)


# --- HTML imprimible --------------------------------------------------------------------------------------------
_CSS = """
body{margin:0;color:#1a1a1a;background:#fff;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:8in;margin:0 auto;padding:.5in}
h1{font-size:22px;margin:0}h2{font-size:15px;margin:0 0 4px}
.sub{color:#555;margin:2px 0 8px}.aviso{font-weight:700;border:1px solid #999;padding:6px 10px;border-radius:6px}
section{border:1px solid #d0d0d0;border-radius:6px;padding:8px 12px;margin:10px 0;break-inside:avoid}
.et{display:inline-block;font-weight:700;border:2px solid #444;border-radius:4px;padding:0 8px;margin-right:6px}
.si{border-color:#1b7a3a;color:#1b7a3a}.no{border-color:#b00020;color:#b00020}.parcial{border-color:#8a6100;color:#8a6100}.nose{border-color:#555;color:#555}
ul{margin:4px 0;padding-left:20px}li{margin:2px 0}
"""


def a_html(d: dict, nota: str | None = None, volver: tuple[str, str] | None = None) -> str:
    """`nota`: aviso extra arriba (la app avisa que un experto lo revise); `volver`: (texto, enlace relativo)."""
    e = lambda x: html.escape(str(x), quote=True)  # noqa: E731
    i = d["idioma"]
    t = _T[i]
    H = [f"<!DOCTYPE html><html lang=\"{i}\"><head><meta charset=\"utf-8\"><title>{e(t['titulo'])}</title>"
         f"<style>{_CSS}</style></head><body><main><h1>{e(t['titulo'])}</h1><p class=\"sub\">{e(t['subtitulo'])}</p>"
         + (f"<p><a href=\"{e(volver[1])}\">{e(volver[0])}</a></p>" if volver else "")
         + f"<p class=\"aviso\">{e(d['aviso'])}</p>" + (f"<p class=\"aviso\">{e(nota)}</p>" if nota else "") + f"<p>{e(t['uso'])}</p>"
         f"<p><b>{e(t['escaneado'])}:</b> " + (e("; ".join(d["escaneos"])) if d["escaneos"] else e(t["sin_escaneos"])) + "</p>"
         f"<p>{e(t['conteo'].format(**d['cuenta']))}</p>"]
    for n, r in enumerate(d["respuestas"], 1):
        H.append(f"<section><h2>{n}. {e(r['pregunta'])}</h2>"
                 f"<p><span class=\"et {r['respuesta']}\">{e(_rotulo(r, t))}</span> {e(r['cuerpo'])}</p><ul>"
                 f"<li><b>{e(t['fuente'])}:</b> " + (e("; ".join(r["fuentes"])) if r["fuentes"] else e(t["sin_fuente"])) + "</li>"
                 + (f"<li><b>{e(t['revisar'])}:</b> {e(r['revisar'])}</li>" if r["revisar"] else "") + "</ul></section>")
    H.append(f"<p class=\"aviso\">{e(d['aviso'])}</p></main></body></html>")
    return _imprimir.preparar("".join(H), t["titulo"], d["fecha"] or None, i)


# --- Comando ------------------------------------------------------------------------------------------------------
def registrar(sub) -> None:
    c = sub.add_parser("cuestionario", help="Respuestas con datos para el cuestionario de seguridad de un cliente, aseguradora o auditor")
    c.add_argument("resultados", nargs="*", help="uno o más JSON de pqc-scan")
    c.add_argument("--plan", help="plan.json con fechas, roles y valores de riesgo editables")
    c.add_argument("--proveedores", help="JSON de `pqc-scan proveedores`")
    c.add_argument("--historial", default=".pqc/historial", help="carpeta del historial de escaneos")
    c.add_argument("--idioma", choices=("es", "en"), default="es", help="idioma de las respuestas (es o en)")
    c.add_argument("--md", help="archivo Markdown de salida (si no hay --md ni --html, se imprime)")
    c.add_argument("--html", help="archivo HTML imprimible de salida")
    c.set_defaults(ejecutar=ejecutar)


def ejecutar(args) -> int:
    from ..historial import cargar
    from .cli import _leer

    resultados = [_leer(r) for r in args.resultados]
    provs = _prov.proveedores_de([_leer(args.proveedores)]) if args.proveedores else None
    objetivos = {r.get("objetivo") for r in resultados if r.get("objetivo")}
    hist = [x for x in cargar(args.historial) if not objetivos or x.get("objetivo") in objetivos]
    d = datos(resultados, _leer(args.plan) if args.plan else None, provs, hist, args.idioma)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(a_html(d))
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(a_markdown(d))
    if not args.md and not args.html:
        sys.stdout.write(a_markdown(d))
    else:
        print("Respuestas listas. Revíselas con su equipo antes de enviarlas." if args.idioma == "es"
              else "Answers ready. Review them with your team before sending them.")
    return 0
