"""R35 (O-058, punto #5): paquete «Evidencia para su auditor / Evidence for your auditor».

`pqc-scan evidencia RESULTADO.json [más.json] --salida CARPETA [--despues DESPUES.json] [--firma auto|ed25519|pq] [--llave X]`

Escribe en CARPETA (todo local, nada sale de la computadora):
  evidencia.json      cada hallazgo con su relación con PCI DSS 4.0 req. 12.3.3, ISO/IEC 27001:2022 A.8.24, NIST IR 8547
                      y CNSA 2.0 (ES/EN), lo que NO cubrimos, el aviso y qué firma se usó
  evidencia.csv       lo mismo en una tabla, en español (para subirlo la propia empresa a su herramienta de auditoría)
  evidence.csv        la tabla en inglés
  RESUMEN.es.md / SUMMARY.en.md   resumen de una página
  MANIFIESTO.sha256 + MANIFIESTO.firma.json   huellas y su firma (reportes/firma.py); `pqc-scan verificar CARPETA` lo revisa

Reglas: nunca va código del cliente (solo regla, algoritmo, archivo, línea u objetivo); nunca dice que la empresa «cumple»
ni que algo está «certificado»: es evidencia y su auditor la confirma. Las fechas de las normas que no se pudieron leer en la
fuente oficial van marcadas «por confirmar». Escrito desde cero, solo biblioteca estándar (+ `cryptography` para Ed25519).
"""
from __future__ import annotations

import csv
import datetime as _dt
import io
import json
import os
import pathlib
import re

from ..modelo import NIVELES, VERSION
from ..seguro import JsonDemasiado, cargar_json_tope, escribir_atomico, verificar_salida
from ..texto_seguro import celda_csv, controles
from . import firma as _firma
from . import manifiesto as _m
from . import textos as _tx
from .plan import familia_hallazgo

AVISO = {
    "es": "Esto es evidencia, no un certificado; confírmelo con su auditor. No afirma que su empresa satisfaga ninguna "
          "norma: muestra lo que el escáner encontró en lo que se escaneó.",
    "en": "This is evidence, not a certificate; confirm it with your auditor. It does not state that your company meets "
          "any standard: it shows what the scanner found in what was scanned.",
}
TITULO = {"es": "Evidencia para su auditor", "en": "Evidence for your auditor"}

ARCHIVOS = ("evidencia.json", "evidencia.csv", "evidence.csv", "RESUMEN.es.md", "SUMMARY.en.md", _m.NOMBRE, _m.FIRMA)

# --------------------------------------------------------------------------- marcos (normas) y su fuente
# estado_fuente: «verificada» solo si se leyó en la fuente oficial; si no, «por confirmar» (ver project docs).
MARCOS = [
    {"id": "PCI-DSS-12.3.3", "nombre": "PCI DSS v4.0 / v4.0.1 — req. 12.3.3",
     "que_pide": {"es": "Documentar y revisar al menos cada 12 meses las suites y protocolos criptográficos en uso: inventario "
                        "al día (con propósito y dónde se usan), vigilar si siguen siendo viables y una estrategia escrita para "
                        "responder a cambios. Práctica recomendada hasta el 31 de marzo de 2025; después, requisito.",
                  "en": "Document and review, at least every 12 months, the cryptographic cipher suites and protocols in use: an "
                        "up-to-date inventory (with purpose and where used), monitoring of their continued viability, and a "
                        "documented strategy to respond to changes. Best practice until March 31, 2025; a requirement after."},
     "aporta": {"es": "El inventario: qué algoritmo y dónde (archivo y línea, o servidor).",
                "en": "The inventory: which algorithm and where (file and line, or server)."},
     "falta": {"es": "El propósito de cada uso, la revisión cada 12 meses, la vigilancia y la estrategia escrita: los pone la empresa.",
               "en": "The purpose of each use, the 12-month review, the monitoring and the written strategy: the company provides them."},
     "fuente": "PCI DSS v4.0.1 (PCI SSC). Texto leído en fuentes secundarias; confirmar en pcisecuritystandards.org.",
     "estado_fuente": "por confirmar"},
    {"id": "ISO-27001-A.8.24", "nombre": "ISO/IEC 27001:2022 — Anexo A 8.24 «Uso de criptografía» / Annex A 8.24 «Use of cryptography»",
     "que_pide": {"es": "Definir y aplicar reglas para el uso eficaz de la criptografía, incluida la gestión de llaves.",
                  "en": "Define and implement rules for the effective use of cryptography, including cryptographic key management."},
     "aporta": {"es": "Dónde se usa criptografía y cuál es vieja: insumo para revisar las reglas internas.",
                "en": "Where cryptography is used and which is legacy: input to review the internal rules."},
     "falta": {"es": "La política de criptografía y la gestión de llaves (custodia, rotación, accesos) de la empresa.",
               "en": "The company's cryptography policy and key management (custody, rotation, access)."},
     "fuente": "ISO/IEC 27001:2022 (norma de pago). Texto del control leído en fuentes secundarias; confirmar con la norma.",
     "estado_fuente": "por confirmar"},
    {"id": "NIST-IR-8547", "nombre": "NIST IR 8547 — Transition to Post-Quantum Cryptography Standards",
     "que_pide": {"es": "Calendario para dejar los algoritmos vulnerables ante cuántica. Versión final del 27-oct-2026: RSA, ECDSA, "
                        "EdDSA, DH y ECDH de cualquier tamaño aprobado quedan «deprecated» (obsoletos) después de 2030 y "
                        "«disallowed» (no permitidos) después de 2035; no trae día exacto.",
                  "en": "Timeline to move off quantum-vulnerable algorithms. Final version of Oct 27, 2026: RSA, ECDSA, "
                        "EdDSA, DH and ECDH of any approved size become «deprecated» after 2030 and «disallowed» "
                        "after 2035; it gives no exact day."},
     "aporta": {"es": "Cuáles hallazgos usan algoritmos vulnerables ante cuántica y cuáles ya no aparecen después del arreglo.",
                "en": "Which findings use quantum-vulnerable algorithms and which no longer appear after the fix."},
     "falta": {"es": "Las fechas internas de la empresa y lo que no se escaneó.",
               "en": "The company's internal dates and whatever was not scanned."},
     "fuente": "https://csrc.nist.gov/pubs/ir/8547/final (doi 10.6028/NIST.IR.8547); tablas leídas el 2026-12-12, ver datos/normas-eua.json.",
     "estado_fuente": "por confirmar"},
    {"id": "CNSA-2.0", "nombre": "NSA CNSA 2.0 (Commercial National Security Algorithm Suite 2.0)",
     "que_pide": {"es": "Solo para sistemas de seguridad nacional de EUA y sus proveedores: ML-KEM-1024, ML-DSA-87, AES-256 y "
                        "SHA-384/512. Fechas publicadas: firma de software solo con CNSA 2.0 hacia 2030; navegadores, "
                        "servidores y nube hacia 2033; todos esos sistemas resistentes a cuántica hacia 2035 (por confirmar en "
                        "la hoja de la NSA).",
                  "en": "Only for US national security systems and their vendors: ML-KEM-1024, ML-DSA-87, AES-256 and "
                        "SHA-384/512. Published dates: software signing exclusively with CNSA 2.0 by 2030; browsers, servers "
                        "and cloud by 2033; all such systems quantum-resistant by 2035 (to be confirmed in the NSA sheet)."},
     "aporta": {"es": "Qué algoritmo de CNSA 2.0 sería el reemplazo de referencia de cada hallazgo.",
                "en": "Which CNSA 2.0 algorithm would be the reference replacement for each finding."},
     "falta": {"es": "Saber si su empresa vende a sistemas de seguridad nacional de EUA (si no, es solo una referencia).",
               "en": "Whether your company sells to US national security systems (if not, it is only a reference)."},
     "fuente": "NSA CNSA 2.0 CSA y FAQ (media.defense.gov). Fechas leídas en fuentes secundarias; por confirmar.",
     "estado_fuente": "por confirmar"},
]

# Relación de cada tipo de hallazgo con cada marco (ES, EN).
CLASES = ("cuantica", "debil_hoy", "otro")
NOMBRE_CLASE = {"cuantica": ("Vulnerable ante cuántica", "Quantum-vulnerable"),
                "debil_hoy": ("Débil hoy (sin cuántica)", "Weak today (no quantum needed)"),
                "otro": ("Otro aviso o revisión", "Other notice or review")}
RELACION = {
    "PCI-DSS-12.3.3": {c: ("Renglón del inventario (algoritmo y dónde). El propósito lo escribe la empresa.",
                           "Inventory row (algorithm and where). The company writes the purpose.") for c in CLASES},
    "ISO-27001-A.8.24": {c: ("Muestra dónde se usa criptografía; insumo para las reglas internas y la gestión de llaves.",
                             "Shows where cryptography is used; input for internal rules and key management.") for c in CLASES},
    "NIST-IR-8547": {
        "cuantica": ("Algoritmo vulnerable ante cuántica: en el calendario de transición (2030 obsoleto, 2035 no permitido, de cualquier tamaño).",
                     "Quantum-vulnerable algorithm: on the transition timeline (2030 deprecated, 2035 disallowed, any size)."),
        "debil_hoy": ("Ya es débil hoy; no depende del calendario cuántico.", "Already weak today; it does not depend on the quantum timeline."),
        "otro": ("Sin relación directa; revisar.", "No direct relation; review."),
    },
    "CNSA-2.0": {
        "cuantica": ("Reemplazo de referencia: ML-KEM-1024 (llaves) o ML-DSA-87 (firmas).",
                     "Reference replacement: ML-KEM-1024 (keys) or ML-DSA-87 (signatures)."),
        "debil_hoy": ("Reemplazo de referencia, donde aplique: AES-256 y SHA-384/512.",
                      "Reference replacement, where it applies: AES-256 and SHA-384/512."),
        "otro": ("Sin relación directa; revisar.", "No direct relation; review."),
    },
}

NO_CUBRIMOS = [
    ("Procesos, políticas y personas: solo vemos archivos y servidores que se escanearon.",
     "Processes, policies and people: we only see the files and servers that were scanned."),
    ("Lo que no se escaneó (otros repositorios, servidores, equipos o proveedores) no tiene evidencia aquí.",
     "Whatever was not scanned (other repositories, servers, devices or vendors) has no evidence here."),
    ("El propósito de cada uso de criptografía, la revisión cada 12 meses y la estrategia escrita que pide PCI DSS 12.3.3.",
     "The purpose of each cryptography use, the 12-month review and the written strategy that PCI DSS 12.3.3 asks for."),
    ("La gestión de llaves: custodia, rotación, quién tiene acceso, respaldos.",
     "Key management: custody, rotation, who has access, backups."),
    ("Módulos de hardware (HSM), terminales de pago y tarjetas.", "Hardware modules (HSM), payment terminals and cards."),
    ("La validación FIPS 140-3 de los módulos criptográficos.", "FIPS 140-3 validation of cryptographic modules."),
    ("Requisitos legales o contractuales de su empresa en México, EUA u otro país.",
     "Legal or contractual requirements for your company in Mexico, the US or elsewhere."),
    ("La opinión de su auditor (QSA en PCI, auditor de ISO 27001): este paquete no la sustituye.",
     "Your auditor's opinion (QSA for PCI, ISO 27001 auditor): this package does not replace it."),
]

_RX_CUANTICA = re.compile(r"RSA|ECDSA|ECDH|ECC|\bEC\b|\bDSA\b|\bDH\b|DIFFIE|X25519|X448|ED25519|ED448|P-?256|P-?384|P-?521|"
                          r"SECP|PRIME256|BRAINPOOL|CURVE", re.I)
_RX_DEBIL = re.compile(r"MD5|MD4|SHA-?1\b|\bDES\b|3DES|TRIPLE.?DES|TDEA|RC4|RC2|BLOWFISH|\bECB\b|\bSSL ?v?[23]\b|"
                       r"\bTLS ?v?1\.?[01]\b", re.I)
_FAM_CUANTICA = {"RSA", "ECC", "DH", "DSA", "JWT", "SSH", "OSSL", "PGP", "DNSSEC", "CERT"}
_FAM_DEBIL = {"MD5", "SHA1", "SIM"}
_PQ = re.compile(r"ML-?KEM|ML-?DSA|SLH-?DSA|KYBER|DILITHIUM|SPHINCS", re.I)


class ErrorEvidencia(ValueError):
    """Error con texto en los dos idiomas: args = (es, en)."""

    def texto(self, idioma: str = "es") -> str:
        return self.args[1] if idioma == "en" and len(self.args) > 1 else self.args[0]

    def __str__(self) -> str:
        return " / ".join(self.args[:2])


def clase(h: dict) -> str:
    """cuantica | debil_hoy | otro. Lo verde (ya postcuántico o solo aviso) siempre es «otro»."""
    if h.get("nivel") == "verde":
        return "otro"
    alg = str(h.get("algoritmo") or "")
    fam = familia_hallazgo(h)
    if _PQ.search(alg) and not _RX_CUANTICA.search(alg.replace("X25519MLKEM", "")):
        return "otro"
    if _RX_CUANTICA.search(alg) or (fam in _FAM_CUANTICA and not _RX_DEBIL.search(alg)):
        return "cuantica"
    if _RX_DEBIL.search(alg) or fam in _FAM_DEBIL:
        return "debil_hoy"
    return "otro"


def _donde(h: dict) -> str:
    if h.get("archivo"):
        return f"{h['archivo']}:{h['linea']}" if h.get("linea") else str(h["archivo"])
    return str(h.get("objetivo") or "")


def _llave(h: dict) -> tuple:
    """Para el antes y después: la línea puede moverse al arreglar, por eso no cuenta."""
    return (h.get("regla"), h.get("archivo") or h.get("objetivo"), h.get("algoritmo"))


def _txt(v, idioma: str) -> str:
    return _tx.neutralizar("" if v is None else str(v), idioma)


def leer_resultado(ruta) -> dict:
    p = pathlib.Path(ruta)
    try:
        d = cargar_json_tope(p)
    except FileNotFoundError as e:
        raise ErrorEvidencia(f"No existe el archivo de resultados: {p.name}", f"The results file does not exist: {p.name}") from e
    except JsonDemasiado as e:   # R42 (O-088)
        raise ErrorEvidencia(e.es, e.en) from e
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise ErrorEvidencia(f"No pude leer el JSON de resultados: {p.name}", f"I could not read the results JSON: {p.name}") from e
    if not isinstance(d, dict) or not isinstance(d.get("hallazgos"), list):
        raise ErrorEvidencia(f"{p.name} no es un resultado de pqc-scan (falta «hallazgos»).",
                             f"{p.name} is not a pqc-scan result (no «hallazgos» list).")
    return d


def construir(resultados: list[dict], despues: list[dict] | None = None, fecha: str | None = None,
              firma_info: dict | None = None) -> dict:
    """Datos del paquete. Sin código: solo regla, nivel, categoría, algoritmo, archivo:línea u objetivo."""
    fecha = fecha or _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()
    despues_llaves = None
    if despues is not None:
        despues_llaves = {_llave(h) for r in despues for h in r.get("hallazgos", []) if isinstance(h, dict)}
    filas, n = [], 0
    for r in resultados:
        for h in r.get("hallazgos", []):
            if not isinstance(h, dict):
                continue
            n += 1
            c = clase(h)
            fam = familia_hallazgo(h)
            if despues_llaves is None:
                estado = "sin_escaneo_posterior"
            else:
                estado = "sigue" if _llave(h) in despues_llaves else "ya_no_aparece"
            filas.append({
                "id": f"E-{n:04d}",
                "nivel": h.get("nivel") if h.get("nivel") in NIVELES else "amarillo",
                "regla": str(h.get("regla") or ""),
                "categoria": str(h.get("categoria") or ""),
                "familia": {"codigo": fam, "es": _tx.nombre_familia(fam, "es"), "en": _tx.nombre_familia(fam, "en")},
                "algoritmo": str(h.get("algoritmo") or ""),
                "donde": _donde(h),
                "contexto": str(h.get("contexto") or "produccion"),
                "clase": c,
                "marcos": {m["id"]: {"es": RELACION[m["id"]][c][0], "en": RELACION[m["id"]][c][1]} for m in MARCOS},
                "despues": estado,
            })
    cuenta = {k: sum(1 for f in filas if f["nivel"] == k) for k in NIVELES}
    por_clase = {k: sum(1 for f in filas if f["clase"] == k) for k in CLASES}
    datos = {
        "formato": "tepantli-evidencia/1",
        "generador": {"nombre": "Tepantli pqc-scan", "version": VERSION},
        "titulo": TITULO,
        "fecha_paquete": fecha,
        "aviso": AVISO,
        "escaneos": [{"objetivo": str(r.get("objetivo") or ""), "fecha": str(r.get("fecha") or ""),
                      "tipo": str(r.get("tipo") or ""), "hallazgos": len(r.get("hallazgos", []))} for r in resultados],
        "escaneos_despues": ([{"objetivo": str(r.get("objetivo") or ""), "fecha": str(r.get("fecha") or ""),
                               "hallazgos": len(r.get("hallazgos", []))} for r in despues] if despues is not None else None),
        "totales": {**cuenta, "total": len(filas), "por_clase": por_clase,
                    "ya_no_aparecen": sum(1 for f in filas if f["despues"] == "ya_no_aparece") if despues is not None else None},
        "marcos": MARCOS,
        "no_cubrimos": [{"es": es, "en": en} for es, en in NO_CUBRIMOS],
        "hallazgos": filas,
        "firma": firma_info or {},
        "privacidad": {"es": "Generado en su computadora. No incluye código ni llaves: solo regla, algoritmo y ubicación.",
                       "en": "Generated on your computer. It includes no code or keys: only rule, algorithm and location."},
    }
    return datos


# --------------------------------------------------------------------------- salidas
_COLS = {
    "es": ["id", "nivel", "regla", "categoria", "familia", "algoritmo", "donde", "contexto", "tipo_de_riesgo",
           "PCI DSS 12.3.3", "ISO/IEC 27001:2022 A.8.24", "NIST IR 8547", "CNSA 2.0", "despues_del_arreglo"],
    "en": ["id", "level", "rule", "category", "family", "algorithm", "where", "context", "risk_type",
           "PCI DSS 12.3.3", "ISO/IEC 27001:2022 A.8.24", "NIST IR 8547", "CNSA 2.0", "after_the_fix"],
}
_NIVEL = {"es": {"rojo": "rojo", "amarillo": "amarillo", "verde": "verde"},
          "en": {"rojo": "red", "amarillo": "yellow", "verde": "green"}}
_DESPUES = {"es": {"sigue": "sigue", "ya_no_aparece": "ya no aparece", "sin_escaneo_posterior": "sin escaneo posterior"},
            "en": {"sigue": "still there", "ya_no_aparece": "no longer appears", "sin_escaneo_posterior": "no later scan"}}


def a_csv(datos: dict, idioma: str = "es") -> str:
    i = 0 if idioma == "es" else 1
    out = io.StringIO(newline="")
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(_COLS[idioma])
    for f in datos["hallazgos"]:
        cat = _tx.suave(f["categoria"]) if idioma == "es" else f["categoria"]
        fila = [f["id"], _NIVEL[idioma][f["nivel"]], f["regla"], cat, f["familia"][idioma], _txt(f["algoritmo"], idioma),
                f["donde"], f["contexto"], NOMBRE_CLASE[f["clase"]][i]]
        fila += [f["marcos"][m["id"]][idioma] for m in MARCOS]
        fila.append(_DESPUES[idioma][f["despues"]])
        w.writerow([celda_csv(c) for c in fila])
    return out.getvalue()


_RES = {
    "es": {"fecha": "Fecha del paquete", "escaneos": "Escaneos incluidos", "hallazgos": "hallazgos",
           "semaforo": "Hallazgos", "rojo": "rojos", "amarillo": "amarillos", "verde": "verdes",
           "clases": "Por tipo de riesgo", "marcos": "Normas y qué aporta este paquete",
           "col": "| Norma | Qué pide | Qué aporta este paquete | Qué falta (lo pone la empresa) | Fuente |",
           "despues": "Antes y después del arreglo", "despues_txt": "{a} de {t} hallazgos ya no aparecen en el escaneo posterior; {s} siguen.",
           "sin_despues": "No se dio un escaneo posterior (`--despues`): no hay antes y después.",
           "no": "Lo que este paquete NO cubre", "firma": "Firma del manifiesto",
           "algoritmo": "Algoritmo", "biblioteca": "Biblioteca", "huella": "Huella de la llave pública",
           "un_uso": "Llave de un solo uso (no se guardó): compare la huella por otro medio con quien le dio el paquete.",
           "guardada": "Llave guardada por quien generó el paquete: la misma huella en varios paquetes indica el mismo origen.",
           "verificar": "Para revisar huellas y firma, sin red: `pqc-scan verificar CARPETA`.",
           "archivos": "Archivos del paquete", "privacidad": "Privacidad"},
    "en": {"fecha": "Package date", "escaneos": "Scans included", "hallazgos": "findings",
           "semaforo": "Findings", "rojo": "red", "amarillo": "yellow", "verde": "green",
           "clases": "By risk type", "marcos": "Standards and what this package provides",
           "col": "| Standard | What it asks | What this package provides | What is missing (the company provides it) | Source |",
           "despues": "Before and after the fix", "despues_txt": "{a} of {t} findings no longer appear in the later scan; {s} are still there.",
           "sin_despues": "No later scan was given (`--despues`): there is no before and after.",
           "no": "What this package does NOT cover", "firma": "Manifest signature",
           "algoritmo": "Algorithm", "biblioteca": "Library", "huella": "Public key fingerprint",
           "un_uso": "One-time key (not saved): compare the fingerprint through another channel with whoever gave you the package.",
           "guardada": "Key kept by whoever generated the package: the same fingerprint across packages points to the same origin.",
           "verificar": "To check fingerprints and signature, offline: `pqc-scan verificar CARPETA`.",
           "archivos": "Package files", "privacidad": "Privacy"},
}
_ESTADO_FUENTE = {"es": {"por confirmar": "por confirmar", "verificada": "verificada"},
                  "en": {"por confirmar": "to be confirmed", "verificada": "verified"}}


def _celda_md(t: str) -> str:
    return str(t).replace("|", "\\|").replace("\n", " ")


_MD_ESPECIALES = re.compile(r"([\\`\[\]<>|])")   # lo que abre enlace, imagen, código, HTML o celda


def _dato_md(t) -> str:
    """S38-05: un dato del JSON de resultados (objetivo, tipo, fecha) va como texto en el resumen: sin saltos de línea ni
    controles, y sin poder abrir un enlace, una imagen, un encabezado o HTML en el Markdown que lee el auditor."""
    t = controles(" ".join(str("" if t is None else t).split())[:300])
    return _MD_ESPECIALES.sub(r"\\\1", t)


def resumen_md(datos: dict, idioma: str = "es") -> str:
    T, i = _RES[idioma], (0 if idioma == "es" else 1)
    t = datos["totales"]
    L = [f"# {TITULO[idioma]}", "", f"> {AVISO[idioma]}", "",
         f"{T['fecha']}: {datos['fecha_paquete']}", "", f"## {T['escaneos']}", ""]
    for e in datos["escaneos"]:
        L.append(f"- {_dato_md(e['objetivo'])} ({_dato_md(e['tipo'])}, {_dato_md(e['fecha'])}): {e['hallazgos']} {T['hallazgos']}")
    L += ["", f"{T['semaforo']}: {t['rojo']} {T['rojo']}, {t['amarillo']} {T['amarillo']}, {t['verde']} {T['verde']} "
               f"({t['total']}).", "", f"## {T['clases']}", ""]
    for c in CLASES:
        L.append(f"- {NOMBRE_CLASE[c][i]}: {t['por_clase'][c]}")
    L += ["", f"## {T['marcos']}", "", T["col"], "|---|---|---|---|---|"]
    for m in datos["marcos"]:
        L.append("| " + " | ".join(_celda_md(x) for x in (m["nombre"], m["que_pide"][idioma], m["aporta"][idioma],
                                                          m["falta"][idioma], _ESTADO_FUENTE[idioma][m["estado_fuente"]]))
                 + " |")
    L += ["", f"## {T['despues']}", ""]
    if datos["escaneos_despues"] is None:
        L.append(T["sin_despues"])
    else:
        a = t["ya_no_aparecen"]
        L.append(T["despues_txt"].format(a=a, t=t["total"], s=t["total"] - a))
    L += ["", f"## {T['no']}", ""]
    L += [f"- {x[idioma]}" for x in datos["no_cubrimos"]]
    f = datos.get("firma") or {}
    if f:
        L += ["", f"## {T['firma']}", "", f["nota"][idioma], "", f"- {T['algoritmo']}: {f['algoritmo']}",
              f"- {T['biblioteca']}: {f['biblioteca']}", f"- {T['huella']}: `{f['huella_llave_publica']}`",
              f"- {T['un_uso'] if f.get('llave_de_un_uso') else T['guardada']}", f"- {T['verificar']}"]
    L += ["", f"## {T['archivos']}", ""] + [f"- `{a}`" for a in ARCHIVOS]
    L += ["", f"{T['privacidad']}: {datos['privacidad'][idioma]}", "", f"> {AVISO[idioma]}", ""]
    return "\n".join(_txt_seguro(x, idioma) for x in L)


def _txt_seguro(linea: str, idioma: str) -> str:
    """Neutraliza palabras de promesa, salvo en el aviso fijo (que las niega a propósito)."""
    if AVISO[idioma] in linea or _firma.AVISO[idioma] in linea:
        return linea
    return _txt(linea, idioma)


# --------------------------------------------------------------------------- escribir el paquete
def _preparar_carpeta(carpeta: pathlib.Path) -> None:
    verificar_salida(carpeta)
    if carpeta.exists():
        if not carpeta.is_dir():
            raise ErrorEvidencia("La salida existe y no es una carpeta.", "The output exists and is not a folder.")
        ajenos = sorted(p.name for p in carpeta.iterdir() if p.name not in ARCHIVOS)
        if ajenos:
            raise ErrorEvidencia("La carpeta de salida tiene otros archivos; usa una carpeta nueva o vacía.",
                                 "The output folder has other files; use a new or empty folder.")


def escribir_paquete(resultados: list[dict], salida, despues: list[dict] | None = None, modo_firma: str = "auto",
                     llave_ruta=None, fecha: str | None = None) -> dict:
    """Escribe el paquete completo y lo firma. Devuelve los datos (con la info de la firma). No manda nada."""
    carpeta = pathlib.Path(os.path.abspath(salida))
    if llave_ruta is not None:
        real_llave = pathlib.Path(os.path.realpath(os.path.abspath(llave_ruta)))
        if pathlib.Path(os.path.realpath(carpeta)) in real_llave.parents:
            raise ErrorEvidencia("El archivo de llave no puede quedar dentro del paquete.",
                                 "The key file cannot be inside the package.")
    _preparar_carpeta(carpeta)
    try:
        llave = _firma.obtener_llave(modo_firma, llave_ruta)
    except _firma.ErrorFirma as e:
        raise ErrorEvidencia(*e.args) from e
    tipo = "pq" if llave.postcuantica else "clasica"
    info = {"algoritmo": llave.algoritmo, "familia": _firma.familia(llave.algoritmo), "postcuantica": llave.postcuantica,
            "biblioteca": llave.biblioteca, "llave_de_un_uso": llave.de_un_uso,
            "huella_llave_publica": _firma.huella_llave(llave.publica),
            "archivo": _m.FIRMA,
            "nota": {k: _firma.NOTA_ALGORITMO[tipo][k].format(alg=llave.algoritmo) for k in ("es", "en")}}
    datos = construir(resultados, despues, fecha, info)
    carpeta.mkdir(parents=True, exist_ok=True)
    for viejo in (_m.NOMBRE, _m.FIRMA):     # de una corrida anterior: se rehacen
        if (carpeta / viejo).is_file() and not (carpeta / viejo).is_symlink():
            (carpeta / viejo).unlink()
    escribir_atomico(carpeta / "evidencia.json", json.dumps(datos, ensure_ascii=False, indent=2) + "\n", 0o644)
    escribir_atomico(carpeta / "evidencia.csv", "\ufeff" + a_csv(datos, "es"), 0o644)
    escribir_atomico(carpeta / "evidence.csv", "\ufeff" + a_csv(datos, "en"), 0o644)
    escribir_atomico(carpeta / "RESUMEN.es.md", resumen_md(datos, "es"), 0o644)
    escribir_atomico(carpeta / "SUMMARY.en.md", resumen_md(datos, "en"), 0o644)
    _m.escribir(carpeta)
    try:
        _firma.firmar_manifiesto(carpeta, llave, fecha)
    except _firma.ErrorFirma as e:
        raise ErrorEvidencia(*e.args) from e
    return datos


# --------------------------------------------------------------------------- comando
_SALIDA = {
    "es": {"listo": "Paquete «Evidencia para su auditor» en: {c}", "firma": "{nota}",
           "huella": "Huella de la llave pública: {h}", "verificar": "Revíselo sin red con: pqc-scan verificar {c}",
           "error": "error"},
    "en": {"listo": "«Evidence for your auditor» package in: {c}", "firma": "{nota}",
           "huella": "Public key fingerprint: {h}", "verificar": "Check it offline with: pqc-scan verificar {c}",
           "error": "error"},
}


def ejecutar(args) -> int:
    import sys
    idioma = getattr(args, "idioma", None) or getattr(args, "_idioma", "es")
    idioma = "en" if idioma == "en" else "es"
    T = _SALIDA[idioma]
    try:
        resultados = [leer_resultado(r) for r in args.resultados]
        despues = [leer_resultado(r) for r in args.despues] if args.despues else None
        datos = escribir_paquete(resultados, args.salida, despues, args.firma, args.llave)
    except ErrorEvidencia as e:
        print(f"{T['error']}: {e.texto(idioma)}", file=sys.stderr)
        return 2
    c = args.salida
    print(T["listo"].format(c=c))
    print(datos["firma"]["nota"][idioma])
    print(T["huella"].format(h=datos["firma"]["huella_llave_publica"]))
    print(AVISO[idioma])
    print(T["verificar"].format(c=c))
    return 0


def registrar(sub) -> None:
    p = sub.add_parser("evidencia", help="Paquete «Evidencia para su auditor»: hallazgos relacionados con PCI DSS 12.3.3, "
                                         "ISO 27001 A.8.24, NIST IR 8547 y CNSA 2.0 (CSV, JSON y resumen ES/EN), con "
                                         "manifiesto firmado en tu computadora; es evidencia, no un certificado")
    p.add_argument("resultados", nargs="+", help="uno o más JSON de pqc-scan")
    p.add_argument("--salida", required=True, help="carpeta nueva o vacía para el paquete")
    p.add_argument("--despues", nargs="+", help="JSON de un escaneo posterior al arreglo (para el antes y después)")
    p.add_argument("--firma", choices=("auto", "ed25519", "pq"), default="auto",
                   help="auto: ML-DSA o SLH-DSA si liboqs está instalado, si no Ed25519; pq: exige liboqs; ed25519: siempre Ed25519")
    p.add_argument("--llave", help="archivo de llave privada para firmar (si no existe, se crea con permisos 0600); "
                                   "sin él se usa una llave de un solo uso")
    p.add_argument("--idioma", choices=("es", "en"), default=None, help="idioma de los mensajes (es|en)")
    p.set_defaults(ejecutar=ejecutar)
