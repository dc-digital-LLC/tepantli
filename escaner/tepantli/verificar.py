"""R20.2: `pqc-scan verificar CARPETA|ZIP` — que un tercero (contador, cliente, auditor) compruebe, sin nosotros y sin red,
que una carpeta de reportes o su .zip no cambió. Solo mira: nunca extrae el .zip a disco, nunca escribe, nunca abre la red.

Revisa: huellas del MANIFIESTO.sha256 (y de los manifiestos de subcarpetas), archivos que faltan o sobran, versión del escáner
y reglas, fechas coherentes y que no vaya código ni llaves. Dice solo INTEGRIDAD: no es una certificación ni una garantía de
cumplimiento legal. R35 (O-058): si junto al manifiesto viene `MANIFIESTO.firma.json` (paquete de evidencia), revisa también
la firma (ML-DSA/SLH-DSA con liboqs si está instalado, o Ed25519); una firma inválida hace que no coincida.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import pathlib
import re
import zipfile
import zlib

from .modelo import VERSION
from .seguro import JsonDemasiado, cargar_json_tope
from .reportes import manifiesto as _m

MAX_ARCHIVOS = 20000
MAX_MB_ARCHIVO = 200          # por archivo; cambia con PQC_VERIFICAR_MAX_MB
MAX_MB_TOTAL = 1000           # en total; cambia con PQC_VERIFICAR_MAX_TOTAL_MB
_JSON_MAX = 20 * 1024 * 1024  # solo se leen enteros los JSON hasta este tamaño

T = {
    "es": {
        "ok": "Los archivos coinciden con el manifiesto ({n} archivo(s)). Esto no prueba quién lo hizo: quien tenga la carpeta puede cambiar los archivos y el manifiesto. Para probar origen hace falta una firma.",
        "ok_firmado": "Los archivos coinciden con el manifiesto firmado ({n} archivo(s)).",
        "cambio": "Este archivo cambió: {x}",
        "falta": "Falta este archivo: {x}",
        "sobra": "Este archivo sobra (no está en el manifiesto): {x}",
        "codigo": "No debería ir aquí (código, llaves o historial): {x}",
        "incoherente": "Dato incoherente: {x}",
        "aviso": "Aviso: {x}",
        "mal": "La carpeta NO coincide con el manifiesto.",
        "sin_manifiesto": "No hay MANIFIESTO.sha256: no se puede comprobar nada.",
        "no_existe": "No existe la ruta o no es una carpeta ni un .zip válido: {x}",
        "insegura": "El .zip no es seguro de abrir: {x}",
        "limite": "Se detuvo porque el contenido es demasiado grande: {x}",
        "huella": "Huella del manifiesto: sha256:{h} — compárala con la que te mandó quien hizo el reporte, por otro medio.",
        "nota": "Esto solo comprueba que los archivos coinciden con el manifiesto; no prueba quién los hizo, no es una certificación ni una garantía de cumplimiento legal.",
        "v_distinta": "los archivos son de la versión {a} del escáner; esta es la {b}. Sirve igual para comprobar que nada cambió.",
        "v_cbom": "la versión del escáner no es la misma en report-data.json ({a}) y en cbom.cdx.json ({b})",
        "regla": "reglas que este escáner no conoce ({n}): {x}. Probablemente son de otra versión.",
        "f_futura": "la fecha {c} ({v}) está en el futuro",
        "f_mal": "la fecha {c} no se entiende ({v})",
        "f_orden": "la fecha del escaneo ({a}) es posterior a la del reporte ({b})",
        "f_cbom": "la fecha del inventario CBOM ({a}) no coincide con la del escaneo ({b})",
        "json_mal": "{x} no es un JSON válido",
        "json_tope": "{x} es demasiado grande o está demasiado anidado para leerlo de forma segura",
        "ruta_mala": "ruta no segura: «{x}»",
        "repetido": "el .zip repite nombres de archivo",
        "muchos": "más de {n} archivos",
        "grande": "«{x}» pasa de {n} MB",
        "total": "el total pasa de {n} MB",
        "cat_cbom": "los archivos dicen catálogos de reglas distintos en report-data.json y en cbom.cdx.json",
        "mismas": "Mismas reglas: se revisó con el mismo catálogo de reglas que tiene instalado este escáner.",
        "otras": "se revisó con otras reglas: el catálogo de reglas de estos archivos no es el de este escáner. Los archivos no cambiaron; solo pudo haber cambiado qué se detecta.",
        "sin_huella": "estos archivos no dicen con qué catálogo de reglas se hicieron (comprobante anterior a R20.8)",
        "exigir_sin": "Se pidió --exigir-firma y el paquete NO trae firma (MANIFIESTO.firma.json). Sin firma no se puede probar quién lo hizo.",
        "exigir_mala": "Se pidió --exigir-firma y la firma NO es válida o está dañada. No confíes en este paquete.",
        "exigir_nover": "Se pidió --exigir-firma y la firma NO se pudo revisar en esta computadora ({x}). Una firma sin revisar no cuenta como válida.",
    },
    "en": {
        "ok": "The files match the manifest ({n} file(s)). This does not prove who made it: anyone who holds the folder can change both the files and the manifest. Proving origin takes a signature.",
        "ok_firmado": "The files match the signed manifest ({n} file(s)).",
        "cambio": "This file changed: {x}",
        "falta": "This file is missing: {x}",
        "sobra": "This file is extra (it is not in the manifest): {x}",
        "codigo": "This should not be here (code, keys or history): {x}",
        "incoherente": "Inconsistent data: {x}",
        "aviso": "Notice: {x}",
        "mal": "The folder does NOT match the manifest.",
        "sin_manifiesto": "There is no MANIFIESTO.sha256: nothing can be checked.",
        "no_existe": "The path does not exist or is neither a folder nor a valid .zip: {x}",
        "insegura": "The .zip is not safe to open: {x}",
        "limite": "Stopped because the content is too large: {x}",
        "huella": "Manifest fingerprint: sha256:{h} — compare it with the one the report's author gave you, through another channel.",
        "nota": "This only checks that the files match the manifest; it does not prove who made them, it is not a certification or a guarantee of legal compliance.",
        "v_distinta": "the files come from scanner version {a}; this one is {b}. It still works to check that nothing changed.",
        "v_cbom": "the scanner version differs between report-data.json ({a}) and cbom.cdx.json ({b})",
        "regla": "rules this scanner does not know ({n}): {x}. They are probably from another version.",
        "f_futura": "the date {c} ({v}) is in the future",
        "f_mal": "the date {c} cannot be understood ({v})",
        "f_orden": "the scan date ({a}) is later than the report date ({b})",
        "f_cbom": "the CBOM inventory date ({a}) does not match the scan date ({b})",
        "json_mal": "{x} is not valid JSON",
        "json_tope": "{x} is too large or nested too deeply to read safely",
        "ruta_mala": "unsafe path: «{x}»",
        "repetido": "the .zip repeats file names",
        "muchos": "more than {n} files",
        "grande": "«{x}» is over {n} MB",
        "total": "the total is over {n} MB",
        "cat_cbom": "the files name different rule catalogs in report-data.json and cbom.cdx.json",
        "mismas": "Same rules: it was checked with the same rule catalog this scanner has installed.",
        "otras": "checked with other rules: the rule catalog of these files is not the one in this scanner. The files did not change; only what gets detected may have.",
        "sin_huella": "these files do not say which rule catalog they were made with (proof from before R20.8)",
        "exigir_sin": "--exigir-firma was requested and the package has NO signature (MANIFIESTO.firma.json). Without a signature, who made it cannot be proven.",
        "exigir_mala": "--exigir-firma was requested and the signature is NOT valid or is damaged. Do not trust this package.",
        "exigir_nover": "--exigir-firma was requested and the signature could NOT be checked on this computer ({x}). An unchecked signature does not count as valid.",
    },
}


class _Limite(Exception):
    pass


class _Insegura(Exception):
    pass


def _entero(var: str, defecto: int) -> int:
    try:
        v = int(os.environ.get(var, ""))
        return v if v > 0 else defecto
    except ValueError:
        return defecto


# ------------------------------------------------------------------ orígenes (carpeta o zip, sin extraer)
class _Carpeta:
    def __init__(self, base: pathlib.Path):
        self.base = base
        self.nombres: list[str] = []
        self.especiales: list[str] = []
        for r, dirs, fs in os.walk(base):
            dirs.sort()
            for d in list(dirs):
                if (pathlib.Path(r) / d).is_symlink():
                    self.especiales.append((pathlib.Path(r) / d).relative_to(base).as_posix())
                    dirs.remove(d)
            for f in fs:
                p = pathlib.Path(r) / f
                rel = p.relative_to(base).as_posix()
                if p.is_symlink() or not p.is_file():
                    self.especiales.append(rel)
                else:
                    self.nombres.append(rel)
                if len(self.nombres) + len(self.especiales) > _entero("PQC_VERIFICAR_MAX_ARCHIVOS", MAX_ARCHIVOS):
                    raise _Limite("muchos")
        self.nombres.sort(key=lambda s: s.encode("utf-8"))

    def abrir(self, nombre: str):
        return open(self.base / nombre, "rb")

    def cerrar(self):
        pass


class _Zip:
    def __init__(self, ruta: pathlib.Path):
        self.z = zipfile.ZipFile(ruta)
        infos = [i for i in self.z.infolist() if not i.is_dir()]
        if len(infos) > _entero("PQC_VERIFICAR_MAX_ARCHIVOS", MAX_ARCHIVOS):
            raise _Limite("muchos")
        self.nombres = [i.filename for i in infos]
        self.especiales: list[str] = []
        if len(set(self.nombres)) != len(self.nombres):
            raise _Insegura("repetido")
        for n in self.nombres:
            if not _m._nombre_seguro(n) or "\\" in n or "\x00" in n or n.endswith("/"):
                raise _Insegura(("ruta_mala", n[:60]))
        self.nombres.sort(key=lambda s: s.encode("utf-8"))

    def abrir(self, nombre: str):
        return self.z.open(nombre)

    def cerrar(self):
        self.z.close()


def _leer(origen, nombre: str, tope: int, acumulado: list[int], tope_total: int, guardar: bool = False):
    """Huella (y, si se pide, los bytes) leyendo de verdad; los tamaños que diga el .zip no se creen."""
    h = hashlib.sha256()
    partes = [] if guardar else None
    n = 0
    with origen.abrir(nombre) as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            n += len(b)
            acumulado[0] += len(b)
            if n > tope:
                raise _Limite(("grande", nombre[:60], tope >> 20))
            if acumulado[0] > tope_total:
                raise _Limite(("total", tope_total >> 20))
            h.update(b)
            if partes is not None and n <= _JSON_MAX:
                partes.append(b)
    return h.hexdigest(), (b"".join(partes) if partes is not None else None)


# ------------------------------------------------------------------ revisiones
def _es_json(n: str) -> bool:
    return n.lower().endswith(".json")


def _fecha(txt):
    try:
        d = _dt.datetime.fromisoformat(str(txt).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d


def _revisar_datos(contenidos: dict[str, bytes], idioma: str, ahora=None):
    """Versión, reglas y fechas de report-data.json y cbom.cdx.json. Devuelve (incoherencias, avisos)."""
    t = T[idioma]
    mal, avisos = [], []
    estados = set()
    ahora = ahora or _dt.datetime.now(_dt.timezone.utc)
    docs = {}
    for n, b in contenidos.items():
        base = n.rsplit("/", 1)[-1]
        if base in ("report-data.json", "cbom.cdx.json"):
            try:
                d = cargar_json_tope(b, nombre=n)
                if not isinstance(d, dict):
                    raise ValueError
                docs[n] = d
            except JsonDemasiado:   # R42 (O-088)
                mal.append(t["json_tope"].format(x=n))
            except (ValueError, UnicodeDecodeError, RecursionError):
                mal.append(t["json_mal"].format(x=n))
    for n, d in docs.items():
        if not n.endswith("report-data.json"):
            continue
        carpeta = n[: -len("report-data.json")]
        gen = d.get("generator") if isinstance(d.get("generator"), dict) else {}
        v = gen.get("version")
        cb = docs.get(carpeta + "cbom.cdx.json")
        vcb = None
        if cb:
            tools = ((cb.get("metadata") or {}).get("tools")) if isinstance(cb.get("metadata"), dict) else None
            comps = tools.get("components") if isinstance(tools, dict) else tools
            if isinstance(comps, list) and comps and isinstance(comps[0], dict):
                vcb = comps[0].get("version")
        if v and vcb and v != vcb:
            mal.append(t["incoherente"].format(x=t["v_cbom"].format(a=v, b=vcb)))
        if v and v != VERSION:
            avisos.append(t["aviso"].format(x=t["v_distinta"].format(a=v, b=VERSION)))
        # versión del catálogo de reglas (R20.8): la huella no coincide o falta solo avisa
        try:
            from .reportes import version_reglas as _vr
            propia = _vr.huella()
        except Exception:  # noqa: BLE001
            propia = None
        rc = d.get("rules_catalog") if isinstance(d.get("rules_catalog"), dict) else {}
        guardada = rc.get("catalog_sha256") if isinstance(rc.get("catalog_sha256"), str) else None
        if cb and isinstance(cb.get("metadata"), dict):
            g2 = _vr.de_propiedad(cb["metadata"].get("properties")) if propia else None
            if g2 and guardada and g2 != guardada:
                mal.append(t["incoherente"].format(x=t["cat_cbom"]))
            guardada = guardada or g2
        if propia:
            if guardada is None:
                estados.add("falta")
                avisos.append(t["aviso"].format(x=t["sin_huella"]))
            elif guardada == propia:
                estados.add("iguales")
            else:
                estados.add("distintas")
                avisos.append(t["aviso"].format(x=t["otras"]))
        # reglas
        try:
            from .reportes import reglas as _reg
            conocidas = {r["id"] for r in _reg.catalogo()}
        except Exception:  # noqa: BLE001
            conocidas = None
        if conocidas:
            hallados = d.get("findings") if isinstance(d.get("findings"), list) else []   # R41 (F41-07): `"findings": 5`
            ids = sorted({str(f.get("regla")) for f in hallados if isinstance(f, dict) and f.get("regla")} - conocidas)
            if ids:
                avisos.append(t["aviso"].format(x=t["regla"].format(n=len(ids), x=", ".join(i[:40] for i in ids[:5]))))
        # fechas
        escaneo = _fecha(d.get("scan_date")) if d.get("scan_date") else None
        informe = _fecha(d.get("report_date")) if d.get("report_date") else None
        for campo, val, dt in (("scan_date", d.get("scan_date"), escaneo), ("report_date", d.get("report_date"), informe)):
            if val and dt is None:
                mal.append(t["incoherente"].format(x=t["f_mal"].format(c=campo, v=str(val)[:40])))
            elif dt and dt > ahora + _dt.timedelta(days=1):
                mal.append(t["incoherente"].format(x=t["f_futura"].format(c=campo, v=str(val)[:40])))
        if escaneo and informe and escaneo.date() > informe.date():
            mal.append(t["incoherente"].format(x=t["f_orden"].format(a=d["scan_date"], b=d["report_date"])))
        if cb and isinstance(cb.get("metadata"), dict) and cb["metadata"].get("timestamp"):
            tc = _fecha(cb["metadata"]["timestamp"])
            if tc is None:
                mal.append(t["incoherente"].format(x=t["f_mal"].format(c="timestamp", v=str(cb["metadata"]["timestamp"])[:40])))
            elif tc > ahora + _dt.timedelta(days=1):
                mal.append(t["incoherente"].format(x=t["f_futura"].format(c="timestamp", v=str(cb["metadata"]["timestamp"])[:40])))
            elif escaneo and abs((tc - escaneo).total_seconds()) > 86400:
                mal.append(t["incoherente"].format(x=t["f_cbom"].format(a=cb["metadata"]["timestamp"], b=d["scan_date"])))
    return mal, avisos, estados


def _sin_codigo(nombres, contenidos) -> list[str]:
    out = []
    for rel in nombres:
        partes = rel.lower().split("/")
        if set(partes[:-1]) & _m.PARTES_PROHIBIDAS or partes[-1] in _m.PARTES_PROHIBIDAS:
            out.append(rel)
        elif os.path.splitext(partes[-1])[1] in _m.EXT_CODIGO:
            out.append(rel)
        elif rel in contenidos:
            t = contenidos[rel].decode("utf-8", errors="replace")
            if _m._CRUDO.search(t) or _m._FRAGMENTO.search(t):
                out.append(rel)
    return out


def _firma_declarada(crudo: bytes):
    """(algoritmo, huella) si evidencia.json dice que el paquete se firmó con MANIFIESTO.firma.json; si no, None."""
    try:
        d = cargar_json_tope(crudo, nombre="evidencia.json")
    except (ValueError, UnicodeDecodeError, RecursionError):   # JsonDemasiado es ValueError: sin firma declarada
        return None
    f = d.get("firma") if isinstance(d, dict) else None
    if not isinstance(f, dict) or f.get("archivo") != _m.FIRMA:
        return None
    return str(f.get("algoritmo") or "?")[:40], str(f.get("huella_llave_publica") or "")[:80] or None


def comprobar(ruta, idioma: str = "es", ahora=None) -> dict:
    """Resultado completo. Claves: ok, error (None o clave de T), detalle, sin_cambios, cambiados, faltan, sobran, codigo,
    incoherencias, avisos. No escribe nada."""
    t = T[idioma]
    r = {"ok": False, "error": None, "detalle": "", "sin_cambios": [], "cambiados": [], "faltan": [], "sobran": [],
         "codigo": [], "incoherencias": [], "avisos": [], "archivos": 0, "reglas": None, "huella_manifiesto": None,
         "firma": None}
    p = pathlib.Path(ruta)
    origen = None
    try:
        try:
            if p.is_dir():
                origen = _Carpeta(p)
            elif p.is_file() and zipfile.is_zipfile(p):
                origen = _Zip(p)
            else:
                r["error"], r["detalle"] = "no_existe", str(ruta)[:100]
                return r
        except _Insegura as e:
            a = e.args[0]
            r["error"] = "insegura"
            r["detalle"] = t[a[0]].format(x=a[1]) if isinstance(a, tuple) else t[a]
            return r
        except _Limite as e:
            r["error"], r["detalle"] = "limite", t["muchos"].format(n=_entero("PQC_VERIFICAR_MAX_ARCHIVOS", MAX_ARCHIVOS))
            return r
        except (zipfile.BadZipFile, OSError):
            r["error"], r["detalle"] = "no_existe", str(ruta)[:100]
            return r
        if _m.NOMBRE not in origen.nombres:
            r["error"] = "sin_manifiesto"
            return r
        tope = _entero("PQC_VERIFICAR_MAX_MB", MAX_MB_ARCHIVO) << 20
        tope_total = _entero("PQC_VERIFICAR_MAX_TOTAL_MB", MAX_MB_TOTAL) << 20
        acum = [0]
        try:
            r["huella_manifiesto"], crudo = _leer(origen, _m.NOMBRE, min(tope, 64 << 20), acum, tope_total, guardar=True)
            try:
                esperado = _m._analizar(crudo.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                r["incoherencias"].append(t["incoherente"].format(x=_m.NOMBRE))
                esperado = {}
            reales, contenidos = {}, {}
            crudo_firma = None
            for n in origen.nombres:
                if n == _m.NOMBRE:
                    continue
                if n == _m.FIRMA:   # R35 (O-058): la firma no está en el manifiesto; se revisa aparte
                    _h, crudo_firma = _leer(origen, n, min(tope, 4 << 20), acum, tope_total, guardar=True)
                    continue
                h, b = _leer(origen, n, tope, acum, tope_total, guardar=_es_json(n))
                reales[n] = h
                if b is not None:
                    contenidos[n] = b
        except _Limite as e:
            a = e.args[0]
            r["error"] = "limite"
            r["detalle"] = t[a[0]].format(**dict(zip(("x", "n") if a[0] == "grande" else ("n",), a[1:])))
            return r
        except OSError:
            r["error"], r["detalle"] = "no_existe", str(ruta)[:100]
            return r
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, zlib.error) as e:
            # CRC malo, cifrado o compresión no soportada: dudoso, nunca un traceback
            r["error"], r["detalle"] = "insegura", type(e).__name__
            return r
        r["archivos"] = len(reales)
        r["sobran"] = sorted((set(reales) | set(origen.especiales)) - set(esperado))
        for rel, huella in sorted(esperado.items()):
            if rel not in reales:
                r["faltan"].append(rel)
            elif reales[rel] == huella:
                r["sin_cambios"].append(rel)
            else:
                r["cambiados"].append(rel)
        # manifiestos de subcarpetas (p. ej. eua/MANIFIESTO.sha256)
        for n in sorted(reales):
            if n.endswith("/" + _m.NOMBRE):
                pref = n[: -len(_m.NOMBRE)]
                try:
                    interno = _m._analizar(contenidos.get(n, b"").decode("utf-8")) if n in contenidos else {}
                except (ValueError, UnicodeDecodeError):
                    r["incoherencias"].append(t["incoherente"].format(x=n))
                    continue
                for rel, huella in sorted(interno.items()):
                    c = pref + rel
                    if c not in reales:
                        if c not in r["faltan"]:
                            r["faltan"].append(c)
                    elif reales[c] != huella and c not in r["cambiados"]:
                        r["cambiados"].append(c)
        if crudo_firma is not None:
            from .reportes import firma as _firma
            r["firma"] = _firma.revisar(crudo_firma, crudo)
            if r["firma"]["estado"] in ("invalida", "mala"):
                r["incoherencias"].append(_firma.mensaje(r["firma"], idioma))
        elif "evidencia.json" in esperado and "evidencia.json" in contenidos:
            # R39 (O-070, R35.7): evidencia.json (cuya huella está en el manifiesto) dice si el paquete se firmó. Si lo dice
            # y MANIFIESTO.firma.json ya no está, alguien quitó la firma: no coincide (antes salía 0 sin avisar).
            declarada = _firma_declarada(contenidos["evidencia.json"])
            if declarada is not None:
                from .reportes import firma as _firma
                r["firma"] = {"estado": "falta", "algoritmo": declarada[0], "postcuantica": None,
                              "huella_llave": declarada[1], "motivo": "firma_borrada"}
                r["incoherencias"].append(_firma.mensaje(r["firma"], idioma))
        r["codigo"] = _sin_codigo([n for n in origen.nombres], contenidos)
        mal, avisos, estados = _revisar_datos(contenidos, idioma, ahora)
        r["reglas"] = "distintas" if "distintas" in estados else "falta" if "falta" in estados else "iguales" if estados else None
        r["incoherencias"] += mal
        r["avisos"] = avisos
        r["ok"] = not (r["cambiados"] or r["faltan"] or r["sobran"] or r["codigo"] or r["incoherencias"])
        return r
    finally:
        if origen is not None:
            origen.cerrar()


def exigir_firma(r: dict) -> dict:
    """R40 (O-073): con --exigir-firma solo una firma `valida` cuenta. Devuelve {cumplida, motivo} con motivo
    sin_firma | invalida | sin_revisar | None. No cambia nada de `comprobar`."""
    f = r.get("firma")
    estado = f["estado"] if f else "ausente"
    if estado == "valida":
        return {"cumplida": True, "motivo": None}
    if estado == "sin_revisar":
        return {"cumplida": False, "motivo": "sin_revisar"}
    if estado in ("invalida", "mala", "falta"):
        return {"cumplida": False, "motivo": "invalida"}
    return {"cumplida": False, "motivo": "sin_firma"}


def mensajes(r: dict, idioma: str = "es") -> list[str]:
    t = T[idioma]
    out = []
    if r["error"]:
        out.append(t[r["error"]].format(x=r["detalle"]))
        if r.get("huella_manifiesto"):
            out.append(t["huella"].format(h=r["huella_manifiesto"]))
        out.append(t["nota"])
        return out
    for x in r["cambiados"]:
        out.append(t["cambio"].format(x=x))
    for x in r["faltan"]:
        out.append(t["falta"].format(x=x))
    for x in r["sobran"]:
        out.append(t["sobra"].format(x=x))
    for x in r["codigo"]:
        out.append(t["codigo"].format(x=x))
    out += r["incoherencias"]
    out += r["avisos"]
    if r.get("reglas") == "iguales":
        out.append(t["mismas"])
    if r.get("firma") and r["firma"]["estado"] in ("valida", "sin_revisar"):
        from .reportes import firma as _firma
        out.append(_firma.mensaje(r["firma"], idioma))
    if not r["ok"]:
        out.append(t["mal"])
    elif r.get("firma") and r["firma"]["estado"] == "valida":
        out.append(t["ok_firmado"].format(n=len(r["sin_cambios"])))   # R39: sin «hace falta una firma» si ya la hay
    else:
        out.append(t["ok"].format(n=len(r["sin_cambios"])))
    if r.get("huella_manifiesto"):
        out.append(t["huella"].format(h=r["huella_manifiesto"]))
    ex = r.get("exigir_firma")
    if ex and not ex["cumplida"]:
        if ex["motivo"] == "sin_revisar":
            out.append(t["exigir_nover"].format(x=(r.get("firma") or {}).get("motivo") or "?"))
        else:
            out.append(t["exigir_mala" if ex["motivo"] == "invalida" else "exigir_sin"])
    out.append(t["nota"])
    return out


def ejecutar(args) -> int:
    idioma = getattr(args, "idioma", None) or getattr(args, "_idioma", "es")
    idioma = idioma if idioma in T else "es"
    r = comprobar(args.ruta, idioma)
    exigir = bool(getattr(args, "exigir_firma", False))
    if exigir and not r["error"]:
        r["exigir_firma"] = exigir_firma(r)
    if getattr(args, "json", False):
        print(json.dumps({**r, "mensajes": mensajes(r, idioma)}, ensure_ascii=False, indent=2))
    else:
        for linea in mensajes(r, idioma):
            print(linea)
    if not r["ok"]:
        return 1
    # R40: con --exigir-firma, sin firma válida revisada sale con 2 (aunque los archivos coincidan)
    return 2 if exigir and not r["exigir_firma"]["cumplida"] else 0


def registrar(sub) -> None:
    p = sub.add_parser("verificar", help="Comprueba sin red que una carpeta de reportes o su .zip no cambió (coincide con el manifiesto, este archivo cambió, falta este archivo); solo mira")
    p.add_argument("ruta", help="carpeta generada por `pqc-scan app` o el .zip de `pqc-scan app --zip`")
    p.add_argument("--json", action="store_true", help="resultado en JSON")
    p.add_argument("--idioma", choices=["es", "en"], default=None, help="idioma de los mensajes (es|en)")
    p.add_argument("--exigir-firma", action="store_true", dest="exigir_firma",
                   help="apagado por defecto: sale con código distinto de 0 si el paquete no trae firma, si es inválida o si no se pudo revisar")
    p.set_defaults(ejecutar=ejecutar)
