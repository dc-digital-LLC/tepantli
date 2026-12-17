#!/usr/bin/env python3
"""Regenera las muestras de venta de Tepantli (O-051) sobre la tienda de la demo.

Uso:  python3 ventas/muestras/regenerar.py [CARPETA_DE_SALIDA]     (por defecto, esta misma carpeta)

Genera, en español e inglés:
  reporte-dueno.{es,en}.{html,pdf}   reporte del dueño con la marca Tepantli
  resumen-junta.{es,en}.{html,pdf}   resumen ejecutivo de 1 página para la junta
  reporte-dueno-despues.{es,en}.{html,pdf}   la tienda a medio migrar (letra C)
  reporte-dueno-migrada.{es,en}.{html,pdf}   la tienda ya migrada con su red de prueba (letra B; O-090)
  resumen-junta-antes-despues.{es,en}.{html,pdf}   la junta «antes → después» con las tres
La red de la migrada es un resultado GUARDADO del laboratorio en 127.0.0.1 (pruebas/demo/red-migrada/); aquí no se mide.
Todo es local (sin red) y determinista: fecha fija de la demo, sin rutas de esta máquina, sin precios.
Solo biblioteca estándar; usa los generadores de escaner/tepantli/reportes.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

AQUI = pathlib.Path(__file__).resolve().parent
RAIZ = AQUI.parents[1]
sys.path.insert(0, str(RAIZ / "escaner"))

FECHA_DEMO = "2026-12-15T12:00:00+00:00"      # fecha fija de la demo: así las muestras no cambian
MARCA = "Tepantli"
NOMBRE = {"es": "Tiendita en línea (demo)", "en": "Online shop (demo)"}

from tepantli.reportes import imprimir, pagina, pdf              # noqa: E402
from tepantli.reportes.resumen import resumen_dueno, revisado              # noqa: E402

TITULO_DUENO = {"es": "Resumen para el dueño — Tiendita en línea (demo)",
                "en": "Owner summary — Online shop (demo)"}
JUNTA = {
    "es": {
        "titulo": "Tepantli · Resumen para la junta", "sub": "Tiendita en línea (demo) · escaneo del {f}",
        "estado": "Dónde estamos", "estado_txt": "{revisado}",
        "riesgo": "Por qué importa", "riesgo_txt": "RSA y las curvas elípticas se rompen con una computadora cuántica. Lo que hoy se cifra o firma con ellas puede guardarse y descifrarse o falsificarse después. NIST ya publicó los reemplazos (ML-KEM, ML-DSA, SLH-DSA).",
        "top": "Los 3 puntos principales", "hacer": "Quién lo hace",
        "pasos": "Siguientes pasos", "p1": "Aprobar el plan de cambio: los arreglos se prueban primero en una copia y se aplican solo con su aprobación.",
        "p2": "Pedir a los proveedores (facturación, banco, correo) su fecha y plan para la criptografía postcuántica.",
        "p3": "Volver a escanear después de cada cambio y comparar contra este primer resultado.",
        "p4": "Que un experto en seguridad revise el reporte antes de usarlo como prueba ante terceros.",
        "priv": "Privacidad: el escaneo se hizo en su computadora. El código y las llaves no se subieron a ningún servidor.",
        "firma_nota": "Espacio para la revisión de un experto en seguridad (en blanco).", "firma": "Revisó",
        "otros": "Cuántos", "aviso": "Aviso",
        "ad": "Antes y después", "antes": "Antes", "despues": "Después (a medio migrar)", "letra": "Letra",
        "ad_nota": "Misma tienda de ejemplo. La letra «después» sigue sin ser A porque la red y los servidores no se escanearon y quedan temas abiertos.",
        "migrada": "Migrada", "despues3": "A medio migrar", "puntos": "Puntos de riesgo", "red": "Red y servidores",
        "red_no": "Sin escanear", "red_si": "Escaneados (127.0.0.1)",
        "ad_nota3": ("Misma tienda de ejemplo en tres momentos. La «migrada» tiene el código arreglado (firma ML-DSA, "
                     "TLS con X25519MLKEM768, SSH con mlkem768x25519) y su red de prueba se escaneó en 127.0.0.1: es un "
                     "resultado guardado del laboratorio local (TLS real con OpenSSL 3.5 y una CA de prueba ML-DSA; SSH con un "
                     "saludo de prueba, no OpenSSH). Queda {l3} y no A porque la llave de host SSH sigue siendo Ed25519: "
                     "la híbrida necesita OpenSSH 10.6 en el servidor y en los clientes.")},
    "en": {
        "titulo": "Tepantli · Board summary", "sub": "Online shop (demo) · scan of {f}",
        "estado": "Where we are", "estado_txt": "{revisado}",
        "riesgo": "Why it matters", "riesgo_txt": "RSA and elliptic curves are broken by a quantum computer. Data encrypted or signed with them today can be stored now and decrypted or forged later. NIST has already published the replacements (ML-KEM, ML-DSA, SLH-DSA).",
        "top": "The 3 main points", "hacer": "Who handles it",
        "pasos": "Next steps", "p1": "Approve the change plan: fixes are tested first on a copy and applied only with your approval.",
        "p2": "Ask vendors (invoicing, bank, email) for their date and plan for post-quantum cryptography.",
        "p3": "Rescan after each change and compare against this first result.",
        "p4": "Have a qualified security expert review the report before using it as evidence for third parties.",
        "priv": "Privacy: the scan ran on your own computer. Code and keys were not uploaded to any server.",
        "firma_nota": "Space for a security expert's review (left blank).", "firma": "Reviewed by",
        "otros": "How many", "aviso": "Notice",
        "ad": "Before and after", "antes": "Before", "despues": "After (half migrated)", "letra": "Grade",
        "ad_nota": "Same example shop. The 'after' grade is still not A because network and servers were not scanned and open topics remain.",
        "migrada": "Migrated", "despues3": "Half migrated", "puntos": "Risk points", "red": "Network and servers",
        "red_no": "Not scanned", "red_si": "Scanned (127.0.0.1)",
        "ad_nota3": ("Same shop at three moments. The migrated one has its code fixed (ML-DSA, X25519MLKEM768, "
                     "mlkem768x25519) and its test network scanned on 127.0.0.1: a saved local lab result (real TLS with "
                     "OpenSSL 3.5 and a test ML-DSA CA; SSH with a test greeting, not OpenSSH). It stays at {l3}, not A: "
                     "the SSH host key is still Ed25519 (a hybrid one needs OpenSSH 10.6).")},
}
NIVEL = {"es": {"rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE"},
         "en": {"rojo": "RED", "amarillo": "YELLOW", "verde": "GREEN"}}


TIENDA_ANTES = "pruebas/demo/tienda"
TIENDA_DESPUES = "pruebas/demo/tienda-avance"
TIENDA_MIGRADA = "pruebas/demo/tienda-migrada"
RED_MIGRADA = "pruebas/demo/red-migrada/red-laboratorio.json"   # O-090: resultado GUARDADO del laboratorio en 127.0.0.1


def red_migrada() -> dict:
    """Resultado de red guardado de la demo migrada (lo escribe pruebas/demo/red-migrada/medir.py; aquí no hay red)."""
    return json.loads((RAIZ / RED_MIGRADA).read_text(encoding="utf-8"))


def resultados_migrada() -> list[dict]:
    """Código de la tienda migrada + su red de prueba guardada: así red y servidores cuentan en la letra."""
    return [escanear(TIENDA_MIGRADA), red_migrada()]


def escanear(tienda: str = TIENDA_ANTES) -> dict:
    """Escanea una copia de la tienda de la demo (solo mira) y fija fecha y nombre del objetivo."""
    with tempfile.TemporaryDirectory(prefix="tepantli-muestras-") as tmp:
        copia = pathlib.Path(tmp) / "tienda"
        shutil.copytree(RAIZ / tienda, copia, ignore=shutil.ignore_patterns("__pycache__", "*.pem", ".pqc"))
        salida = pathlib.Path(tmp) / "antes.json"
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "SystemDrive", "TEMP", "TMP", "PATH") if k in os.environ}
        subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); del sys.argv[1]; "
                        "from tepantli.cli import main; sys.exit(main())", str(RAIZ / "escaner"),
                        "codigo", ".", "--json", str(salida)],
                       cwd=copia, env=env, stdout=subprocess.DEVNULL, check=False)   # sale 1 si hay rojos
        res = json.loads(salida.read_text(encoding="utf-8"))
    res["fecha"], res["objetivo"] = FECHA_DEMO, "tienda (demo)"
    res["hallazgos"].sort(key=lambda h: (h["archivo"], h["linea"], h["regla"]))
    return res


def _tabla_ad(r: dict, r2: dict, idioma: str, r3: dict | None = None) -> list[tuple[str, ...]]:
    """Filas (concepto, antes, después[, migrada]) para el lado a lado."""
    T = JUNTA[idioma]
    E = NIVEL[idioma]
    rs = [x for x in (r, r2, r3) if x]
    filas = [(T["letra"], *(x["letra"]["letra"] or "-" for x in rs)),
             ("Semáforo" if idioma == "es" else "Traffic light", *(E[x["semaforo"]] for x in rs)),
             (revisado_etq(idioma), *(str(x["totales"]["problemas"]) for x in rs))]
    if r3:
        filas += [(T["puntos"], *(str(x["letra"]["puntos"]) for x in rs)),
                  (T["red"], *(T["red_no"] if "red" in x["letra"]["sin_evidencia"] else T["red_si"] for x in rs))]
    return filas


def revisado_etq(idioma: str) -> str:
    return "Temas abiertos" if idioma == "es" else "Open topics"


def junta_html(r: dict, idioma: str, despues: dict | None = None, migrada: dict | None = None) -> str:
    T, E = JUNTA[idioma], NIVEL[idioma]
    t, f = r["totales"], r["fecha"][:10]
    e = pagina._e
    top = "".join(f"<li><b>{e(p['titulo'])}</b> ({E[p['nivel']]}). {e(T['hacer'])}: {e(p['quien'])}</li>"
                  for p in r["problemas"][:3])
    pasos = "".join(f"<li>{e(T[k])}</li>" for k in ("p1", "p2", "p3", "p4"))
    ad = ""
    if despues:
        filas = "".join(f"<tr><th>{e(a)}</th>" + "".join(f"<td>{e(x)}</td>" for x in xs) + "</tr>"
                        for a, *xs in _tabla_ad(r, despues, idioma, migrada))
        cols = [T["antes"], T["despues3"], T["migrada"]] if migrada else [T["antes"], T["despues"]]
        nota = T["ad_nota3"].format(l3=migrada["letra"]["letra"]) if migrada else T["ad_nota"]
        ad = (f'<h2>{e(T["ad"])}</h2><table><tr><th></th>{"".join(f"<th>{e(c)}</th>" for c in cols)}</tr>{filas}</table>'
              f'<p>{e(nota)}</p>')
    cuerpo = (f'<p class="marca">{e(MARCA)}</p><h1>{e(T["titulo"].split("· ", 1)[1])}</h1>'
              f'<p class="sub">{e(T["sub"].format(f=f))}</p>'
              f'<div class="sem {r["semaforo"]}"><span class="dot" aria-hidden="true">●</span>'
              f'<span>{E[r["semaforo"]]}</span></div>'
              f'<h2>{e(T["estado"])}</h2><p>{e(T["estado_txt"].format(revisado=revisado(t, idioma)))}</p>'
              f'<h2>{e(T["riesgo"])}</h2><p>{e(T["riesgo_txt"])}</p>'
              f'{ad}<h2>{e(T["top"])}</h2><ol>{top}</ol>'
              f'<h2>{e(T["pasos"])}</h2><ol>{pasos}</ol>'
              f'<footer><p>{e(T["priv"])}</p><div class="aviso">{e(r["aviso"])}</div>'
              f'<p>{e(T["firma"])}: ______________________</p></footer>')
    css = pagina._CSS + pagina._CSS_MARCA + ".sub{color:var(--mut);margin:0 0 8px}ol{margin:4px 0;padding-left:22px}li{margin:3px 0}\n"
    titulo = T["titulo"]
    doc = ('<!doctype html>\n<html lang="%s"><head><meta charset="utf-8">'
           '<meta name="viewport" content="width=device-width,initial-scale=1">'
           '<meta name="color-scheme" content="light dark">'
           "<title>%s</title><style>%s</style></head><body><main>%s</main></body></html>\n"
           % (idioma, e(titulo), css, cuerpo))
    return imprimir.preparar(doc, titulo, f, idioma)


def junta_pdf(r: dict, idioma: str, despues: dict | None = None, migrada: dict | None = None) -> bytes:
    T, E = JUNTA[idioma], NIVEL[idioma]
    t, f = r["totales"], r["fecha"][:10]
    g, n = (10, 9) if migrada else (11, 10)        # con las tres columnas la letra baja un punto para caber en 1 página
    d = pdf.Documento(T["titulo"], idioma, f"{T['titulo']} · {f}")
    d.parrafo(MARCA, 13, negrita=True, color=(0.12, 0.23, 0.37))
    d.titulo_principal(T["titulo"].split("· ", 1)[1])
    d.parrafo(T["sub"].format(f=f), 11, gris=0.25)
    d.semaforo(r["semaforo"], E[r["semaforo"]])
    d.seccion(T["estado"])
    d.parrafo(T["estado_txt"].format(revisado=revisado(t, idioma)), g)
    d.seccion(T["riesgo"])
    d.parrafo(T["riesgo_txt"], g)
    if despues:
        d.seccion(T["ad"])
        for a, b, c, *m in _tabla_ad(r, despues, idioma, migrada):
            d.parrafo(f"{a}: {T['antes']} {b}  →  {T['despues3' if m else 'despues']} {c}"
                      + (f"  →  {T['migrada']} {m[0]}" if m else ""),
                      n, vineta="•")
        d.parrafo(T["ad_nota3"].format(l3=migrada["letra"]["letra"]) if migrada else T["ad_nota"], 9, gris=0.25)
    d.seccion(T["top"])
    for i, p in enumerate(r["problemas"][:3], 1):
        d.parrafo(f"{i}. {p['titulo']} ({E[p['nivel']]}). {T['hacer']}: {p['quien']}", n)
    d.seccion(T["pasos"])
    for k in ("p1", "p2", "p3", "p4"):
        d.parrafo(T[k], n, vineta="•")
    d.parrafo(T["priv"], 9, gris=0.25)
    d.caja(r["aviso"], 9)
    d.firma(T["firma_nota"], [T["firma"]])
    if len(d.paginas) != 1:
        raise SystemExit(f"El resumen de la junta ({idioma}) debe caber en 1 página y tiene {len(d.paginas)}.")
    return d.bytes()


TITULO_DESPUES = {"es": "Resumen para el dueño — Tiendita en línea, a medio migrar (demo)",
                  "en": "Owner summary — Online shop, half migrated (demo)"}


TITULO_MIGRADA = {"es": "Resumen para el dueño — Tiendita en línea, ya migrada (demo; red y SSH: resultado guardado del laboratorio en 127.0.0.1; TLS real con llave de prueba, SSH con saludo de prueba, no OpenSSH)",
                  "en": "Owner summary — Online shop, migrated (demo; network and SSH: saved lab result on 127.0.0.1; real TLS with a test key, SSH with a test greeting, not OpenSSH)"}


def generar(salida: pathlib.Path) -> list[pathlib.Path]:
    escaneo, despues, migrada = escanear(), escanear(TIENDA_DESPUES), resultados_migrada()
    salida.mkdir(parents=True, exist_ok=True)
    hechos = []
    for idioma in ("es", "en"):
        r = resumen_dueno([escaneo], {}, None, idioma)
        r["fecha"] = FECHA_DEMO
        r2 = resumen_dueno([despues], {}, None, idioma)
        r2["fecha"] = FECHA_DEMO
        r3 = resumen_dueno(migrada, {}, None, idioma)
        r3["fecha"] = FECHA_DEMO
        archivos = {
            f"reporte-dueno.{idioma}.html": pagina.a_html(r, TITULO_DUENO[idioma], None, MARCA).encode("utf-8"),
            f"reporte-dueno.{idioma}.pdf": pdf.dueno(r, TITULO_DUENO[idioma], None, MARCA),
            f"resumen-junta.{idioma}.html": junta_html(r, idioma).encode("utf-8"),
            f"resumen-junta.{idioma}.pdf": junta_pdf(r, idioma),
            f"reporte-dueno-despues.{idioma}.html": pagina.a_html(r2, TITULO_DESPUES[idioma], None, MARCA).encode("utf-8"),
            f"reporte-dueno-despues.{idioma}.pdf": pdf.dueno(r2, TITULO_DESPUES[idioma], None, MARCA),
            f"reporte-dueno-migrada.{idioma}.html": pagina.a_html(r3, TITULO_MIGRADA[idioma], None, MARCA).encode("utf-8"),
            f"reporte-dueno-migrada.{idioma}.pdf": pdf.dueno(r3, TITULO_MIGRADA[idioma], None, MARCA),
            f"resumen-junta-antes-despues.{idioma}.html": junta_html(r, idioma, r2, r3).encode("utf-8"),
            f"resumen-junta-antes-despues.{idioma}.pdf": junta_pdf(r, idioma, r2, r3),
        }
        for nombre, datos in archivos.items():
            (salida / nombre).write_bytes(datos)
            hechos.append(salida / nombre)
    return hechos


if __name__ == "__main__":
    destino = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else AQUI
    for h in generar(destino):
        print("listo:", h.name)
