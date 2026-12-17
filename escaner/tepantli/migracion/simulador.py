"""`pqc-scan arreglar simular`: simulador de impacto ANTES de aprobar un arreglo TLS (O-062, punto #10).

Cruza el perfil TLS de hoy y el propuesto (versiones, grupos y, si cambias el certificado, la firma) con una lista
LOCAL de clientes: un registro de nginx con variables `$ssl_*` o una lista escrita por ti (CSV). Da una tabla por
cliente, IP y SNI: quién pasa hoy, quién pasa con el cambio y quién se rompe.

Todo es local: solo lee los dos archivos que le das; no usa la red ni corre programas. Lo que no se puede saber
desde el registro (p. ej. si un cliente que negoció TLS 1.2 también habla TLS 1.3) sale como «dudoso», nunca como
«pasa». Es una estimación para decidir con calma; la prueba real es la copia en tu servidor de pruebas (`--copia`).

Fuentes:
- Variables de nginx `$ssl_protocol`, `$ssl_server_name`, `$ssl_curves`, `$ssl_sigalgs`, `$ssl_ciphers`: código de nginx
  (src/http/modules/ngx_http_ssl_module.c y src/event/ngx_event_openssl.c, rama master, leído 2026-12-17). `$ssl_curves`
  lista los grupos del cliente separados por «:»; los que OpenSSL no conoce salen como «0x11ecd» (hex + «d»).
- Puntos de código: X25519MLKEM768 0x11ec, SecP256r1MLKEM768 0x11eb, SecP384r1MLKEM1024 0x11ed, ML-KEM 512/768/1024
  0x0200-0x0202, firmas mldsa44/65/87 0x0904-0x0906 (oqs-provider ALGORITHMS.md, leído 2026-12-17).
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..seguro import leer_sin_enlaces, limpio

TOPE_BYTES = 64 * 1024 * 1024
TOPE_LINEAS = 500_000
TOPE_CLIENTES = 10_000
TOPE_LISTA = 256          # S38-01: grupos o firmas distintos por cliente (un ClientHello real trae decenas)

ORDEN = {"ssl3": 0, "1.0": 1, "1.1": 2, "1.2": 3, "1.3": 4}
_VERSION = {"sslv3": "ssl3", "ssl3": "ssl3", "tlsv1": "1.0", "tlsv1.0": "1.0", "tls1": "1.0", "1.0": "1.0", "1": "1.0",
            "tlsv1.1": "1.1", "tls1.1": "1.1", "1.1": "1.1", "tlsv1.2": "1.2", "tls1.2": "1.2", "1.2": "1.2",
            "tlsv1.3": "1.3", "tls1.3": "1.3", "1.3": "1.3"}

_GRUPO = {
    "prime256v1": "secp256r1", "secp256r1": "secp256r1", "p-256": "secp256r1", "p256": "secp256r1", "0x0017": "secp256r1",
    "secp384r1": "secp384r1", "p-384": "secp384r1", "p384": "secp384r1", "0x0018": "secp384r1",
    "secp521r1": "secp521r1", "p-521": "secp521r1", "p521": "secp521r1", "0x0019": "secp521r1",
    "x25519": "x25519", "0x001d": "x25519", "x448": "x448", "0x001e": "x448",
    "x25519mlkem768": "x25519mlkem768", "0x11ec": "x25519mlkem768",
    "secp256r1mlkem768": "secp256r1mlkem768", "0x11eb": "secp256r1mlkem768",
    "secp384r1mlkem1024": "secp384r1mlkem1024", "0x11ed": "secp384r1mlkem1024",
    "mlkem512": "mlkem512", "0x0200": "mlkem512", "mlkem768": "mlkem768", "0x0201": "mlkem768",
    "mlkem1024": "mlkem1024", "0x0202": "mlkem1024",
}
GRUPOS_PQ = {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "mlkem512", "mlkem768", "mlkem1024"}

_FIRMA = {"mldsa44": "ml-dsa-44", "ml-dsa-44": "ml-dsa-44", "0x0904": "ml-dsa-44",
          "mldsa65": "ml-dsa-65", "ml-dsa-65": "ml-dsa-65", "0x0905": "ml-dsa-65",
          "mldsa87": "ml-dsa-87", "ml-dsa-87": "ml-dsa-87", "0x0906": "ml-dsa-87"}


def _norm_hex(t: str) -> str:
    """nginx escribe los grupos que OpenSSL no conoce como «0x11ecd» (hex y una «d»): se deja «0x11ec»."""
    m = re.fullmatch(r"0x([0-9a-f]{1,4})d?", t)
    return f"0x{int(m.group(1), 16):04x}" if m else t


def norm_version(t: str) -> str | None:
    return _VERSION.get(t.strip().lower())


def norm_grupo(t: str) -> str:
    t = _norm_hex(t.strip().lower())
    return _GRUPO.get(t, t)


def norm_firma(t: str) -> str:
    t = _norm_hex(t.strip().lower())
    if t.startswith("slh-dsa") or t.startswith("slhdsa"):
        return t
    return _FIRMA.get(t, t)


def es_firma_pq(f: str | None) -> bool:
    return bool(f) and (f.startswith("ml-dsa") or f.startswith("slh-dsa") or f.startswith("slhdsa"))


def _lista(valor: str | None) -> list[str]:
    if valor is None:
        return []
    v = valor.strip().strip('"')
    if v in ("", "-"):
        return []
    return [x for x in re.split(r"[:;,\s]+", v) if x]


# ---------------------------------------------------------------- perfil (lo que acepta el servidor)

@dataclass
class Perfil:
    versiones: set[str] | None = None   # None = no lo dice el archivo (lo que traiga el servidor)
    grupos: list[str] | None = None     # None = lista por defecto de OpenSSL (no se sabe)
    firma: str | None = None            # algoritmo de la llave del certificado, si cambia
    origen: str = ""

    def a_dict(self) -> dict:
        return {"versiones": sorted(self.versiones, key=ORDEN.get) if self.versiones is not None else None,
                "grupos": self.grupos, "firma": self.firma, "origen": self.origen}


def perfil_de_texto(texto: str) -> Perfil:
    """`versiones=1.2,1.3 grupos=X25519MLKEM768:X25519 firma=ML-DSA-65` (separado por espacios o «;»)."""
    p = Perfil(origen="perfil")
    for k, v in re.findall(r"(\w+)\s*=\s*([^\s;]+)", texto):
        k = k.lower()
        if k in ("versiones", "versions", "protocolos", "protocols"):
            vs = {norm_version(x) for x in _lista(v)}
            if None in vs:
                raise ValueError(f"versión de TLS desconocida en --perfil: {limpio(v)} (usa 1.2, 1.3, TLSv1.2...)")
            p.versiones = vs
        elif k in ("grupos", "groups", "curvas", "curves"):
            p.grupos = [norm_grupo(x) for x in _lista(v)]
        elif k in ("firma", "signature", "llave", "key"):
            p.firma = norm_firma(v)
        else:
            raise ValueError(f"no conozco «{limpio(k)}» en --perfil; usa versiones=, grupos= y firma=")
    return p


_NGX_PROT = re.compile(r"^\s*ssl_protocols\s+([^;#]*);", re.M)
_NGX_CURVA = re.compile(r"^\s*ssl_ecdh_curve\s+([^;#]*);", re.M)
_AP_PROT = re.compile(r"^\s*SSLProtocol\s+([^#\r\n]*)", re.M | re.I)
_AP_GRUPOS = re.compile(r"^\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(\S+)", re.M | re.I)


def perfil_de_config(tipo: str, texto: str, origen: str = "") -> tuple[Perfil, list[str]]:
    """Perfil de un archivo nginx o Apache. Devuelve (perfil, avisos). Con varios bloques se usa el primero."""
    avisos: list[str] = []
    p = Perfil(origen=origen or tipo)
    if tipo == "nginx":
        prot, grupos = _NGX_PROT.findall(texto), _NGX_CURVA.findall(texto)
        if prot:
            p.versiones = {v for v in (norm_version(x) for x in prot[0].split()) if v}
    elif tipo == "apache":
        from .tls import _apache_habilitados
        prot, grupos = _AP_PROT.findall(texto), _AP_GRUPOS.findall(texto)
        if prot:
            p.versiones = {v for v in (norm_version(x) for x in _apache_habilitados(prot[0])) if v}
    else:
        raise ValueError(f"el simulador lee nginx y Apache; para {tipo} escribe el perfil con --perfil "
                         "(p. ej. --perfil \"versiones=1.2,1.3 grupos=X25519MLKEM768:X25519:prime256v1\")")
    if grupos and grupos[0].strip().lower() != "auto":
        p.grupos = [norm_grupo(x) for x in _lista(grupos[0])]
    if len({x.strip() for x in prot}) > 1 or len({x.strip() for x in grupos}) > 1:
        avisos.append("El archivo tiene varios bloques con valores distintos: se usó el primero. Para otro, usa --perfil.")
    return p, avisos


# ---------------------------------------------------------------- clientes

@dataclass
class Cliente:
    nombre: str
    ip: str
    sni: str
    versiones: set[str] = field(default_factory=set)
    versiones_completas: bool = False    # True si la lista dice TODO lo que habla (lista escrita a mano)
    grupos: list[str] | None = None      # None = no se sabe
    firmas: list[str] | None = None
    vistas: int = 1
    techo: str | None = None             # versión más alta que SÍ sabemos que no supera (ver `simular`)


def _agregar(clientes: dict, c: Cliente) -> None:
    clave = (c.nombre, c.ip, c.sni)
    viejo = clientes.get(clave)
    if viejo is None:
        if len(clientes) >= TOPE_CLIENTES:
            return
        clientes[clave] = c
        return
    viejo.vistas += 1
    viejo.versiones |= c.versiones
    for campo in ("grupos", "firmas"):
        nuevo = getattr(c, campo)
        if nuevo:
            # S38-01: sin búsqueda en lista (era cuadrático con un registro hostil) y con tope por cliente
            actual = getattr(viejo, campo) or []
            if len(actual) < TOPE_LISTA:
                vistos = dict.fromkeys(actual)
                vistos.update(dict.fromkeys(nuevo))
                actual = list(vistos)[:TOPE_LISTA]
            setattr(viejo, campo, actual)


_KV = re.compile(r'(\w+)=("[^"]*"|\S+)')
_ALIAS = {"ip": "ip", "remote_addr": "ip", "addr": "ip", "sni": "sni", "ssl_server_name": "sni", "host": "sni",
          "proto": "versiones", "protocol": "versiones", "ssl_protocol": "versiones", "version": "versiones",
          "versiones": "versiones", "versions": "versiones",
          "curves": "grupos", "ssl_curves": "grupos", "grupos": "grupos", "groups": "grupos",
          "sigalgs": "firmas", "ssl_sigalgs": "firmas", "firmas": "firmas", "signatures": "firmas",
          "nombre": "nombre", "name": "nombre", "cliente": "nombre", "client": "nombre"}


def _de_campos(d: dict[str, str], completas: bool) -> Cliente | None:
    campos = {_ALIAS[k.lower()]: v for k, v in d.items() if k and k.lower() in _ALIAS}
    ip = (campos.get("ip") or "").strip().strip('"')
    sni = (campos.get("sni") or "").strip().strip('"')
    nombre = (campos.get("nombre") or "").strip().strip('"')
    if not (ip or sni or nombre):
        return None
    vs = {v for v in (norm_version(x) for x in _lista(campos.get("versiones"))) if v}
    grupos = list(dict.fromkeys(norm_grupo(x) for x in _lista(campos.get("grupos"))))[:TOPE_LISTA] or None
    firmas = list(dict.fromkeys(norm_firma(x) for x in _lista(campos.get("firmas"))))[:TOPE_LISTA] or None
    return Cliente(limpio(nombre, 80), limpio(ip, 60), limpio(sni if sni != "-" else "", 120), vs,
                   completas and bool(vs), grupos, firmas)


def leer_clientes(ruta: str | Path) -> tuple[list[Cliente], dict]:
    """Lee la lista de clientes. Formatos (se adivinan):
    - CSV con encabezado: nombre,ip,sni,versiones,grupos,firmas (listas separadas por «:» o espacio). La lista
      escrita a mano dice TODO lo que habla cada cliente.
    - Registro con pares campo=valor por línea (log_format de nginx sugerido en `arreglar simular --help`). Del registro solo se
      sabe la versión que se NEGOCIÓ, no todas las que habla el cliente.
    No sigue enlaces simbólicos. Tope: 64 MB, 500 000 líneas, 10 000 clientes distintos."""
    datos = leer_sin_enlaces(ruta, TOPE_BYTES + 1)
    meta = {"lineas": 0, "ignoradas": 0, "cortado": len(datos) > TOPE_BYTES, "formato": ""}
    texto = datos[:TOPE_BYTES].decode("utf-8", errors="replace")
    clientes: dict = {}
    lineas = [l for l in texto.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if len(lineas) > TOPE_LINEAS:
        lineas, meta["cortado"] = lineas[:TOPE_LINEAS], True
    meta["lineas"] = len(lineas)
    if lineas and "=" not in lineas[0] and re.search(r"\b(ip|sni|nombre|name)\b", lineas[0], re.I):
        meta["formato"] = "csv"
        for fila in csv.DictReader(io.StringIO("\n".join(lineas))):
            c = _de_campos({k.strip(): (v or "") for k, v in fila.items() if isinstance(k, str)}, True)
            if c is None:
                meta["ignoradas"] += 1
            else:
                _agregar(clientes, c)
    else:
        meta["formato"] = "registro"
        for l in lineas:
            c = _de_campos(dict(_KV.findall(l)), False)
            if c is None:
                meta["ignoradas"] += 1
            else:
                _agregar(clientes, c)
    meta["cortado"] = meta["cortado"] or len(clientes) >= TOPE_CLIENTES
    return list(clientes.values()), meta


# ---------------------------------------------------------------- evaluación

def _txt_v(v: str) -> str:
    return "SSLv3" if v == "ssl3" else f"TLS {v}"


def evaluar(c: Cliente, p: Perfil) -> dict:
    """{"estado": "pasa"|"falla"|"dudoso", "pq": True|False|None, "es": [...], "en": [...]}"""
    est, es, en = "pasa", [], []

    def marcar(nuevo: str, m_es: str, m_en: str) -> None:
        nonlocal est
        if nuevo == "falla" or (nuevo == "dudoso" and est == "pasa"):
            est = nuevo
        es.append(m_es)
        en.append(m_en)

    mejor = None
    if p.versiones is not None and c.versiones:
        comunes = c.versiones & p.versiones
        if comunes:
            mejor = max(comunes, key=ORDEN.get)
        else:
            alto_c, alto_p = max(c.versiones, key=ORDEN.get), max(p.versiones, key=ORDEN.get)
            pide = ", ".join(_txt_v(v) for v in sorted(p.versiones, key=ORDEN.get))
            sabido = c.versiones_completas or (c.techo is not None and ORDEN[c.techo] < ORDEN[min(p.versiones, key=ORDEN.get)])
            if not sabido and ORDEN[alto_p] > ORDEN[alto_c]:
                marcar("dudoso", f"el registro solo muestra {_txt_v(alto_c)}; no se sabe si habla {pide}",
                       f"the log only shows {_txt_v(alto_c)}; unknown whether it speaks {pide}")
            else:
                marcar("falla", f"el cliente usa {_txt_v(alto_c)} y el servidor pediría {pide}",
                       f"the client uses {_txt_v(alto_c)} and the server would require {pide}")
    elif c.versiones:
        mejor = max(c.versiones, key=ORDEN.get)

    pq = None
    if p.grupos is not None and c.grupos is not None:
        comunes = [g for g in p.grupos if g in c.grupos]
        if not comunes:
            if mejor is not None and ORDEN[mejor] <= ORDEN["1.2"]:
                marcar("dudoso", "sin grupo en común; en TLS 1.2 podría seguir con intercambio RSA (tampoco postcuántico)",
                       "no common group; with TLS 1.2 it might still use RSA key exchange (not post-quantum either)")
            else:
                marcar("falla", "no tiene ningún grupo en común con el servidor", "it shares no group with the server")
            pq = False
        else:
            pq = any(g in GRUPOS_PQ for g in comunes) and (mejor is None or mejor == "1.3")
    elif p.grupos is not None and all(g in GRUPOS_PQ for g in p.grupos):
        marcar("dudoso", "el servidor solo aceptaría grupos postcuánticos y no se sabe cuáles ofrece el cliente",
               "the server would only accept post-quantum groups and the client's groups are unknown")
    elif c.grupos is not None and p.grupos is None:
        pq = None   # lista por defecto de OpenSSL: depende de la versión del servidor

    if es_firma_pq(p.firma):
        if mejor is not None and mejor != "1.3":
            marcar("falla", f"la firma {p.firma.upper()} solo va en TLS 1.3 y el cliente usa {_txt_v(mejor)}",
                   f"{p.firma.upper()} signatures only work with TLS 1.3 and the client uses {_txt_v(mejor)}")
        elif c.firmas is None:
            marcar("dudoso", f"no se sabe si el cliente acepta certificados {p.firma.upper()}",
                   f"unknown whether the client accepts {p.firma.upper()} certificates")
        elif p.firma not in c.firmas:
            marcar("falla", f"el cliente no acepta certificados {p.firma.upper()}",
                   f"the client does not accept {p.firma.upper()} certificates")
    return {"estado": est, "pq": pq if est != "falla" else False, "es": es, "en": en}


def simular(clientes: list[Cliente], despues: Perfil, antes: Perfil | None = None) -> dict:
    filas = []
    for c in clientes:
        # Del registro solo sale la versión negociada. Si HOY el servidor ya permitía una más alta y el cliente
        # negoció una más baja, es que no habla la más alta: ese es su techo.
        if not c.versiones_completas and c.versiones and antes is not None and antes.versiones:
            alto_c = max(c.versiones, key=ORDEN.get)
            if ORDEN[max(antes.versiones, key=ORDEN.get)] > ORDEN[alto_c]:
                c.techo = alto_c
        d = evaluar(c, despues)
        a = evaluar(c, antes) if antes is not None else None
        se_rompe = a is not None and a["estado"] == "pasa" and d["estado"] == "falla"
        filas.append({"nombre": c.nombre, "ip": c.ip, "sni": c.sni, "vistas": c.vistas,
                      "antes": a, "despues": d, "se_rompe": se_rompe})
    peso = {"falla": 0, "dudoso": 1, "pasa": 2}
    filas.sort(key=lambda f: (not f["se_rompe"], peso[f["despues"]["estado"]], f["nombre"], f["ip"], f["sni"]))
    cuenta = {k: sum(1 for f in filas if f["despues"]["estado"] == k) for k in ("pasa", "dudoso", "falla")}
    resumen = {"clientes": len(filas), **cuenta, "se_rompen": sum(f["se_rompe"] for f in filas),
               "postcuanticos": sum(1 for f in filas if f["despues"]["pq"])}
    if antes is not None:
        resumen["pasan_hoy"] = sum(1 for f in filas if f["antes"]["estado"] == "pasa")
    return {"filas": filas, "resumen": resumen, "despues": despues.a_dict(),
            "antes": antes.a_dict() if antes is not None else None}


# ---------------------------------------------------------------- salida

_EST = {"es": {"pasa": "pasa", "falla": "FALLA", "dudoso": "dudoso"}, "en": {"pasa": "passes", "falla": "FAILS", "dudoso": "unsure"}}


def tabla(sim: dict, idioma: str = "es") -> str:
    en = idioma == "en"
    E = _EST["en" if en else "es"]
    hay_antes = sim["antes"] is not None
    cab = ["Client" if en else "Cliente", "IP", "SNI"] + (["Today" if en else "Hoy"] if hay_antes else []) + \
          ["With the change" if en else "Con el cambio", "Post-quantum" if en else "Postcuántico"]
    filas = []
    for f in sim["filas"]:
        pq = {True: "yes" if en else "sí", False: "no", None: "?"}[f["despues"]["pq"]]
        r = [f["nombre"] or "-", f["ip"] or "-", f["sni"] or "-"]
        if hay_antes:
            r.append(E[f["antes"]["estado"]])
        r += [E[f["despues"]["estado"]] + (" (breaks)" if en and f["se_rompe"] else " (se rompe)" if f["se_rompe"] else ""), pq]
        filas.append(r)
    anchos = [max(len(x) for x in col) for col in zip(cab, *filas)] if filas else [len(x) for x in cab]
    out = ["  ".join(x.ljust(a) for x, a in zip(cab, anchos)), "  ".join("-" * a for a in anchos)]
    for f, r in zip(sim["filas"], filas):
        out.append("  ".join(x.ljust(a) for x, a in zip(r, anchos)).rstrip())
        for m in f["despues"]["en" if en else "es"]:
            out.append(f"    - {m}")
    return "\n".join(out)


def explicar(sim: dict, meta: dict, idioma: str = "es") -> str:
    en = idioma == "en"
    r = sim["resumen"]
    lineas = []
    if en:
        fuente = {"csv": "your CSV list", "registro": "the log"}.get(meta.get("formato"), "the list")
        lineas.append(f"Impact simulation (local, estimate): {r['clientes']} client(s) from {fuente}.")
        lineas.append(f"With the change: {r['pasa']} pass, {r['dudoso']} unsure, {r['falla']} fail; "
                      f"{r['postcuanticos']} would use post-quantum key exchange.")
        if "pasan_hoy" in r:
            lineas.append(f"Today {r['pasan_hoy']} pass. Would break: {r['se_rompen']}.")
    else:
        fuente = {"csv": "de tu lista CSV", "registro": "del registro"}.get(meta.get("formato"), "de la lista")
        lineas.append(f"Simulación de impacto (local, estimación): {r['clientes']} cliente(s) {fuente}.")
        lineas.append(f"Con el cambio: {r['pasa']} pasan, {r['dudoso']} dudosos, {r['falla']} fallan; "
                      f"{r['postcuanticos']} usarían intercambio postcuántico.")
        if "pasan_hoy" in r:
            lineas.append(f"Hoy pasan {r['pasan_hoy']}. Se romperían: {r['se_rompen']}.")
    if meta.get("cortado"):
        lineas.append("The list was cut at the limit (64 MB, 500,000 lines or 10,000 clients)." if en else
                      "La lista se cortó en el tope (64 MB, 500 000 líneas o 10 000 clientes).")
    lineas.append("")
    lineas.append(tabla(sim, idioma))
    lineas.append("")
    lineas.append("«unsure» means the list does not say enough; test with --copia on a test server before approving."
                  if en else "«dudoso» quiere decir que la lista no dice lo suficiente; prueba con --copia en un servidor de pruebas antes de aprobar.")
    return "\n".join(lineas)


def a_json(sim: dict, meta: dict) -> str:
    return json.dumps({"simulacion": sim, "lista": meta}, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- CLI

def perfiles_desde_archivo(ruta: str | Path, tipo: str | None) -> tuple[Perfil, Perfil, str, list[str]]:
    """(antes, después, tipo, avisos): el perfil de hoy y el que deja la propuesta de `arreglar tls`."""
    from .tls import adivinar_tipo, proponer
    texto = leer_sin_enlaces(ruta).decode("utf-8", errors="surrogateescape")
    tipo = tipo or adivinar_tipo(ruta, texto)
    if tipo not in ("nginx", "apache"):
        raise ValueError(f"el simulador lee nginx y Apache (esto parece {tipo or 'otro tipo'}); usa --perfil para escribir el perfil a mano")
    antes, av1 = perfil_de_config(tipo, texto, "actual")
    despues, av2 = perfil_de_config(tipo, proponer(tipo, texto, ruta).nuevo, "propuesta")
    return antes, despues, tipo, list(dict.fromkeys(av1 + av2))


def ejecutar(args) -> int:
    idioma = getattr(args, "_idioma", "es")
    en = idioma == "en"
    if bool(args.archivo) == bool(args.perfil):
        raise ValueError("indica el archivo de configuración (nginx/Apache) o --perfil, uno de los dos")
    avisos: list[str] = []
    if args.archivo:
        antes, despues, _tipo, avisos = perfiles_desde_archivo(args.archivo, args.tipo)
    else:
        despues = perfil_de_texto(args.perfil)
        antes = perfil_de_texto(args.actual) if args.actual else None
    if args.firma:
        despues.firma = norm_firma(args.firma)
    clientes, meta = leer_clientes(args.clientes)
    if not clientes:
        raise ValueError(f"no encontré clientes en {limpio(args.clientes)}; mira el formato en `pqc-scan arreglar simular --help`")
    sim = simular(clientes, despues, antes)
    if args.json:
        print(a_json(sim, meta))
    else:
        for a in avisos:
            print(f"{'Warning' if en else 'Aviso'}: {_aviso_en(a) if en else a}")
        print(explicar(sim, meta, idioma))
    return 1 if sim["resumen"]["se_rompen"] or (antes is None and sim["resumen"]["falla"]) else 0


def _aviso_en(a: str) -> str:
    return ("The file has several blocks with different values: the first one was used. For another one, use --perfil."
            if a.startswith("El archivo tiene varios") else a)


AYUDA = """Simula, ANTES de aprobar un arreglo TLS, quién de tus clientes pasa y quién falla. Todo local: solo lee los dos
archivos que le das; no usa la red. Es una estimación: lo dudoso se dice como dudoso.

Lista de clientes (--clientes), uno de dos formatos:
  1) CSV escrito por ti, con encabezado:  nombre,ip,sni,versiones,grupos,firmas
     terminal-caja,10.0.0.5,pagos.ejemplo.mx,TLSv1.2,x25519:prime256v1,
  2) Registro de nginx con pares campo=valor, por ejemplo con:
     log_format tepantli 'ip=$remote_addr sni=$ssl_server_name proto=$ssl_protocol curves=$ssl_curves sigalgs=$ssl_sigalgs';
     ($ssl_sigalgs solo existe en nginx recientes; si no lo tienes, quítalo.)

Código de salida: 1 si algún cliente que hoy pasa fallaría con el cambio (con --perfil sin --actual: si alguno falla); 0 si no."""


def registrar_en(asub) -> None:
    s = asub.add_parser("simular", help="Simulador de impacto: con tu lista de clientes (registro o CSV), quién pasa y quién falla con el arreglo TLS (local, sin red)",
                        description=AYUDA, formatter_class=argparse.RawDescriptionHelpFormatter)
    s.add_argument("archivo", metavar="ARCHIVO", nargs="?", help="configuración nginx o Apache; se compara hoy contra la propuesta de `arreglar tls`")
    s.add_argument("--clientes", required=True, metavar="LISTA", help="registro de nginx (campo=valor) o CSV con nombre,ip,sni,versiones,grupos,firmas")
    s.add_argument("--tipo", choices=("nginx", "apache"), help="si no se indica, se adivina")
    s.add_argument("--perfil", metavar="TEXTO", help="perfil propuesto escrito a mano: \"versiones=1.2,1.3 grupos=X25519MLKEM768:X25519 firma=ML-DSA-65\"")
    s.add_argument("--actual", metavar="TEXTO", help="con --perfil: el perfil de hoy, para ver quién se rompe")
    s.add_argument("--firma", metavar="ALGORITMO", help="si también cambias el certificado: algoritmo de su llave (p. ej. ML-DSA-65)")
    s.add_argument("--json", action="store_true", help="imprime el resultado en JSON")
    s.set_defaults(ejecutar=ejecutar)
