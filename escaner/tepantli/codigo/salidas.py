"""Salidas extra del escáner de código: CBOM (CycloneDX 1.7 por defecto, 1.6 opcional), resumen en
Markdown, anotaciones de GitHub Actions, reporte Code Quality de GitLab y SARIF 2.1.0.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import uuid
from pathlib import Path

from .. import semaforo_uso as _uso
from ..cbom_campos import a_1_7
from ..cbom_version import validar_version
from ..modelo import VERSION, Resultado, nivel_efectivo
from ..texto_seguro import md_codigo, md_inline


def _vr():
    from ..reportes import version_reglas   # perezoso: reportes importa del escáner de código
    return version_reglas

ETIQUETA = {"rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE"}
_SEGURIDAD_GITLAB = {"rojo": "critical", "amarillo": "minor", "verde": "info"}


# --- CBOM ----------------------------------------------------------------------
def _ref(texto: str) -> str:
    return re.sub(r"[^a-z0-9.\-]+", "-", texto.lower()).strip("-")


def _purl(evidencia: dict) -> str | None:
    eco, paquete = evidencia.get("ecosistema"), evidencia.get("paquete")
    if not eco or not paquete:
        return None
    version = evidencia.get("version")
    if eco == "maven" and ":" in paquete:
        grupo, art = paquete.split(":", 1)
        base = f"pkg:maven/{grupo}/{art}"
    elif eco == "npm" and paquete.startswith("@"):
        base = "pkg:npm/" + paquete.replace("@", "%40", 1)
    else:
        base = f"pkg:{eco}/{paquete}"
    if version and re.fullmatch(r"[\w.\-+]+", version):
        base += f"@{version}"
    return base


def _props_politica(ev: dict, pref: str) -> list[dict]:
    """Clase de la política y ficha del sistema (rol, criticidad, exposición, área) como propiedades CycloneDX."""
    out = []
    if (ev.get("politica") or {}).get("clase"):
        out.append({"name": pref + "politica", "value": ev["politica"]["clase"]})
    for k, v in sorted((ev.get("sistema") or {}).items()):
        out.append({"name": f"{pref}sistema:{k}", "value": str(v)})
    return out


def cbom(res: Resultado, version: str | None = None) -> dict:
    """CBOM sencillo en CycloneDX (1.7 por defecto, 1.6 con `version`) con los algoritmos, protocolos y librerías encontrados."""
    componentes: dict[str, dict] = {}
    for h in res.hallazgos:
        ev = h.evidencia or {}
        ocurrencia = {"location": h.archivo or "", "line": h.linea} if h.linea else {"location": h.archivo or ""}
        propiedades = [
            {"name": "pqc-scan:nivel", "value": h.nivel},
            {"name": "pqc-scan:regla", "value": h.regla},
            *_props_politica(ev, "pqc-scan:"),
        ]
        if h.categoria == "dependencia":
            ref = "lib/" + _ref(ev.get("ecosistema", "") + "-" + ev.get("paquete", h.algoritmo))
            comp = componentes.get(ref)
            if comp is None:
                comp = {"type": "library", "bom-ref": ref, "name": ev.get("paquete", h.algoritmo),
                        "properties": propiedades, "evidence": {"occurrences": []}}
                if ev.get("version"):
                    comp["version"] = ev["version"]
                purl = _purl(ev)
                if purl:
                    comp["purl"] = purl
                componentes[ref] = comp
            comp["evidence"]["occurrences"].append(ocurrencia)
            continue
        primitiva = ev.get("primitiva", "unknown")
        if primitiva == "protocol":
            ref = "crypto/protocol/" + _ref(h.algoritmo)
            props_cripto = {"assetType": "protocol", "protocolProperties": {
                "type": "tls" if "TLS" in h.algoritmo or "SSL" in h.algoritmo else "other",
                "version": h.algoritmo.replace("TLS ", "").replace("SSLv", "ssl"),
            }}
        else:
            if h.categoria != "codigo" or ev.get("familia") == "PEM":
                continue
            ref = "crypto/algorithm/" + _ref(h.algoritmo)
            alg = {"primitive": primitiva if primitiva in {
                "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
                "key-agree", "kem", "ae", "combiner", "other", "unknown"} else "unknown"}
            if ev.get("tamano"):
                alg["parameterSetIdentifier"] = str(ev["tamano"])
            if h.nivel in ("rojo", "amarillo") and ev.get("familia") not in ("PEM",):
                alg["nistQuantumSecurityLevel"] = 0
            elif "nivel_nist" in ev:
                alg["nistQuantumSecurityLevel"] = ev["nivel_nist"]
            props_cripto = {"assetType": "algorithm", "algorithmProperties": alg}
        comp = componentes.get(ref)
        if comp is None:
            comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": h.algoritmo,
                    "cryptoProperties": props_cripto, "properties": propiedades,
                    "evidence": {"occurrences": []}}
            componentes[ref] = comp
        comp["evidence"]["occurrences"].append(ocurrencia)

    semilla = hashlib.sha256(f"{res.objetivo}|{res.fecha}".encode()).hexdigest()
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": validar_version(version),
        "serialNumber": f"urn:uuid:{uuid.UUID(semilla[:32])}",
        "version": 1,
        "metadata": {
            "timestamp": res.fecha,
            "tools": {"components": [{"type": "application", "name": "pqc-scan", "version": VERSION}]},
            "component": {"type": "application", "bom-ref": "objetivo",
                          "name": Path(res.objetivo).resolve().name or res.objetivo},
            "properties": [{"name": "pqc-scan:semaforo", "value": res.resumen()["semaforo"]}, _vr().propiedad(),
                           *({"name": f"pqc-scan:etiqueta:{k}", "value": v} for k, v in sorted(res.etiquetas.items()))],
        },
        "components": list(componentes.values()),
    }
    return a_1_7(doc) if doc["specVersion"] == "1.7" else doc


def escribir_cbom(res: Resultado, salida: str, version: str | None = None) -> None:
    with open(salida, "w", encoding="utf-8") as f:
        json.dump(cbom(res, version), f, ensure_ascii=False, indent=2)


# --- Markdown (resumen del PR) -----------------------------------------------------
def _celda(texto: str) -> str:
    """Celda de tabla Markdown: una línea, sin HTML crudo ni ligas (R19.47)."""
    return md_inline(texto or "").replace("|", "\\|").strip()


def markdown(res: Resultado, prefijo: str = "", diff: str | None = None, sarif_omitidos: int = 0) -> str:
    r = res.resumen()
    titulo = {"rojo": "Hay criptografía vieja que bloquea este cambio",
              "amarillo": "Hay cosas para revisar, pero nada bloquea",
              "verde": "Sin criptografía vieja"}[r["semaforo"]]
    lineas = [
        f"## pqc-scan: semáforo **{ETIQUETA[r['semaforo']]}**",
        "",
        f"**{titulo}.**  ",
        f"Rojo: **{r['rojo']}** · Amarillo: **{r['amarillo']}** · Verde: **{r['verde']}**"
        + (f" · Solo líneas nuevas contra `{md_codigo(diff)}`" if diff else " · Escaneo completo"),
        "",
    ]
    visibles = [h for h in res.hallazgos if h.nivel != "verde"]
    if visibles:
        lineas += ["| Nivel | Archivo:línea | Algoritmo | Qué pasa | Cómo arreglarlo |",
                   "|---|---|---|---|---|"]
        for h in visibles:
            donde = f"`{md_codigo(f'{prefijo}{h.archivo}:{h.linea}' if h.linea else f'{prefijo}{h.archivo}')}`"
            lineas.append(f"| **{ETIQUETA[h.nivel]}** | {donde} | {_celda(h.algoritmo)} | "
                          f"{_celda(h.explicacion_es)} | {_celda(h.arreglo_es)} |")
        lineas.append("")
    verdes = [h for h in res.hallazgos if h.nivel == "verde"]
    if verdes:
        lineas.append(f"<details><summary>Uso postcuántico encontrado ({len(verdes)})</summary>\n")
        for h in verdes:
            lineas.append(f"- `{md_codigo(f'{prefijo}{h.archivo}:{h.linea}')}` — {_celda(h.algoritmo)}")
        lineas.append("\n</details>\n")
    if sarif_omitidos:
        lineas.append(f"**Aviso:** el SARIF para Code scanning solo lleva los hallazgos más graves (rojo primero): "
                      f"**{sarif_omitidos}** quedaron fuera por los límites de GitHub. Este resumen y el JSON los traen todos.")
        lineas.append("")
    lineas.append("Para ignorar una línea a propósito, agrega el comentario `pqc-scan: ignorar` en esa línea.")
    lineas.append("")
    return "\n".join(lineas)


# --- Anotaciones de GitHub -------------------------------------------------------------
def _esc_dato(t: str) -> str:
    return t.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(t: str) -> str:
    return _esc_dato(t).replace(":", "%3A").replace(",", "%2C")


def anotaciones_github(res: Resultado, prefijo: str = "") -> list[str]:
    salida = []
    for h in res.hallazgos:
        if h.nivel == "verde":
            continue
        tipo = "error" if (h.nivel == "rojo" and (h.contexto == "produccion" or res.incluir_pruebas)) else "warning"
        props = [f"file={_esc_prop(prefijo + (h.archivo or ''))}"]
        if h.linea:
            props.append(f"line={h.linea}")
        props.append(f"title={_esc_prop(f'{h.regla} {h.algoritmo}')}")
        msg = f"{h.explicacion_es}\nCómo arreglarlo: {h.arreglo_es}"
        salida.append(f"::{tipo} {','.join(props)}::{_esc_dato(msg)}")
    return salida


# --- Code Quality de GitLab ------------------------------------------------------------
def codequality_gitlab(res: Resultado, prefijo: str = "") -> list[dict]:
    salida = []
    for h in res.hallazgos:
        if h.nivel == "verde":
            continue
        ruta = prefijo + (h.archivo or "")
        huella = hashlib.sha256(f"{h.regla}|{ruta}|{h.linea}|{h.algoritmo}".encode()).hexdigest()
        salida.append({
            "description": f"[{ETIQUETA[h.nivel]}] {h.algoritmo}: {h.explicacion_es} Cómo arreglarlo: {h.arreglo_es}",
            "check_name": h.regla,
            "fingerprint": huella,
            "severity": _SEGURIDAD_GITLAB[h.nivel],
            "location": {"path": ruta, "lines": {"begin": h.linea or 1}},
        })
    return salida


# --- SARIF 2.1.0 (para GitHub Code Scanning y otras herramientas) -----------------------
SARIF_ESQUEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_NIVEL_SARIF = {"rojo": "error", "amarillo": "warning"}   # lo verde no se incluye: no es un problema


def _uri_sarif(ruta: str) -> str:
    """Ruta relativa a la raíz escaneada, con `/` y sin `./` ni `/` al inicio."""
    ruta = ruta.replace("\\", "/")
    while ruta.startswith("./"):
        ruta = ruta[2:]
    return ruta.lstrip("/")


# Límites de GitHub Code scanning para un SARIF subido (confirmados en github/docs 9fb6558; ver project docs R19.7
# y the pending-items list §32 S1). Se usan con margen.
MAX_RESULTADOS_SARIF = 5000        # resultados por run: GitHub solo muestra los de mayor severidad
MAX_RUNS_SARIF = 20                # nosotros escribimos siempre 1 run
MAX_BYTES_SARIF_GZIP = 9_500_000   # tope de GitHub: 10 MB comprimido con gzip
_ORDEN_SARIF = {"error": 0, "warning": 1, "note": 2}


def _tam_gzip(doc: dict) -> int:
    return len(gzip.compress(json.dumps(doc, ensure_ascii=False).encode("utf-8"), compresslevel=6))


def sarif(res: Resultado, prefijo: str = "", max_resultados: int = MAX_RESULTADOS_SARIF,
          max_bytes_gzip: int = MAX_BYTES_SARIF_GZIP) -> dict:
    """SARIF 2.1.0. Privacidad: SIN fragmentos ni texto del código (nada de `snippet`,
    `contextRegion` ni `fragmento`); solo regla, archivo relativo, línea, nivel, mensaje y ayuda.
    Lo verde (uso postcuántico) no se incluye. Lo rojo de pruebas/ejemplos sale como `warning`.

    Si se pasa de los límites de GitHub (resultados por run o tamaño comprimido) se recorta por severidad,
    el rojo (`error`) primero; cuántos quedaron fuera va en `runs[0].properties.pqcOmitidos`.
    """
    reglas: dict[str, dict] = {}
    resultados: list[dict] = []
    for h in res.hallazgos:
        nivel = nivel_efectivo(h.nivel, h.contexto, res.incluir_pruebas)
        if nivel == "verde":
            continue
        if h.regla not in reglas:
            ayuda = f"{h.explicacion_es}\n\nCómo arreglarlo: {h.arreglo_es}"
            if h.explicacion_en:
                ayuda += f"\n\n{h.explicacion_en}\nHow to fix it: {h.arreglo_en}"
            reglas[h.regla] = {
                "id": h.regla,
                "name": h.regla,
                "shortDescription": {"text": f"pqc-scan: {h.algoritmo}"},
                "help": {"text": ayuda},
                "defaultConfiguration": {"level": _NIVEL_SARIF[h.nivel]},
            }
        r = {
            "ruleId": h.regla,
            "level": _NIVEL_SARIF[nivel],
            "message": {"text": f"{h.algoritmo}: {h.explicacion_es}"},
        }
        ev = h.evidencia or {}
        grav = _uso.gravedad(h)   # O-076: «critico» (roto hoy) o «alto» (riesgo cuántico); campo nuevo
        if (ev.get("politica") or {}).get("clase") or ev.get("sistema") or grav:
            r["properties"] = {**({"pqcPolitica": ev["politica"]["clase"]} if (ev.get("politica") or {}).get("clase") else {}),
                               **({"pqcSistema": ev["sistema"]} if ev.get("sistema") else {}),
                               **({"pqcGravedad": grav} if grav else {})}
        if h.archivo:
            ubicacion = {"artifactLocation": {"uri": _uri_sarif(prefijo + h.archivo)}}
            if h.linea:
                ubicacion["region"] = {"startLine": h.linea}
            r["locations"] = [{"physicalLocation": ubicacion}]
        huella = hashlib.sha256(f"{h.regla}|{h.archivo}|{h.linea}|{h.algoritmo}".encode()).hexdigest()
        r["partialFingerprints"] = {"pqcScan/v1": huella}
        resultados.append(r)

    def armar(rs: list[dict], omitidos: dict[str, int]) -> dict:
        usadas = {r["ruleId"] for r in rs}
        run = {
            "tool": {"driver": {"name": "pqc-scan", "version": VERSION,
                                "rules": [v for k, v in reglas.items() if k in usadas]}},
            "results": rs,
        }
        if omitidos:
            run["properties"] = {"pqcOmitidos": sum(omitidos.values()), "pqcOmitidosPorNivel": omitidos}
        if res.etiquetas:
            run.setdefault("properties", {})["pqcEtiquetas"] = dict(sorted(res.etiquetas.items()))
        return {"$schema": SARIF_ESQUEMA, "version": "2.1.0", "runs": [run]}

    def recortar(n: int) -> dict:
        resto = resultados[n:]
        por_nivel: dict[str, int] = {}
        for r in resto:
            por_nivel[r["level"]] = por_nivel.get(r["level"], 0) + 1
        return armar(resultados[:n], por_nivel)

    # más graves primero (el orden original se conserva dentro de cada nivel)
    resultados.sort(key=lambda r: _ORDEN_SARIF[r["level"]])
    n = min(len(resultados), max(0, max_resultados))
    doc = recortar(n)
    if _tam_gzip(doc) > max_bytes_gzip:
        bajo, alto = 0, n  # el mayor n que cabe (el tamaño crece con n)
        while bajo < alto:
            medio = (bajo + alto + 1) // 2
            if _tam_gzip(recortar(medio)) <= max_bytes_gzip:
                bajo = medio
            else:
                alto = medio - 1
        doc = recortar(bajo)
    return doc


def sarif_omitidos(doc: dict) -> int:
    return int((doc["runs"][0].get("properties") or {}).get("pqcOmitidos", 0))


def escribir_sarif(res: Resultado, salida: str, prefijo: str = "") -> int:
    """Escribe el SARIF y devuelve cuántos hallazgos quedaron fuera por los límites de GitHub."""
    doc = sarif(res, prefijo=prefijo)
    with open(salida, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    return sarif_omitidos(doc)


def resumen_nube(res: Resultado) -> dict:
    """Resumen para la app de paga (solo si la empresa conecta su cuenta).

    Solo lleva regla, nivel, algoritmo, archivo, línea y categoría. NUNCA lleva
    `fragmento`, ni explicaciones, ni evidencia, ni contenido del código.
    """
    campos = ("regla", "nivel", "algoritmo", "archivo", "linea", "categoria")
    return {
        "herramienta": "pqc-scan",
        "version": VERSION,
        "formato": "resumen-nube",
        "fecha": res.fecha,
        "tipo": res.tipo,
        "resumen": res.resumen(),
        "hallazgos": [{k: getattr(h, k) for k in campos if getattr(h, k) not in (None, "")}
                      for h in res.hallazgos],
    }
