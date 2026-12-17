#!/usr/bin/env python3
"""Genera la página "Qué revisa el escáner" (ES y EN) a partir del código del escáner. Solo biblioteca estándar.

Fuente de verdad: el catálogo de reglas (`tepantli.reportes.reglas.catalogo()`, el mismo de `escaner/REGLAS.md`),
las extensiones y nombres de archivo que escanea `tepantli.codigo.escaner`, las etiquetas de lenguaje de
`tepantli.codigo.lenguajes` y los protocolos de `tepantli.red.starttls`. Si otra rama agrega un lenguaje, una
extensión, un grupo de reglas o un protocolo, basta con volver a correr este script (no se edita la página a mano).

Regenerar:
    python pagina/generar_cobertura.py

Escribe pagina/que-revisa.html y pagina/en/what-we-scan.html. No sube nada a ningún sitio y no usa red.
"""
from __future__ import annotations

import html
import pathlib
import sys

RAIZ = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "escaner"))

from tepantli.codigo import escaner as _esc  # noqa: E402
from tepantli.codigo import lenguajes as _leng  # noqa: E402
from tepantli.codigo import opensslcnf as _ossl  # noqa: E402
from tepantli.red import starttls as _st  # noqa: E402
from tepantli.reportes import reglas as _reglas  # noqa: E402

COMANDO = "python pagina/generar_cobertura.py"
SALIDAS = {"es": RAIZ / "pagina" / "que-revisa.html", "en": RAIZ / "pagina" / "en" / "what-we-scan.html"}

# extensión -> nombre del lenguaje. Una extensión nueva sin nombre aquí sale igual, bajo "Otros".
_LENG_NOMBRE = {
    ".py": "Python", ".pyw": "Python", ".pyi": "Python",
    ".js": "JavaScript / TypeScript", ".mjs": "JavaScript / TypeScript", ".cjs": "JavaScript / TypeScript",
    ".jsx": "JavaScript / TypeScript", ".ts": "JavaScript / TypeScript", ".tsx": "JavaScript / TypeScript",
    ".mts": "JavaScript / TypeScript", ".cts": "JavaScript / TypeScript",
    ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala", ".sc": "Scala", ".sbt": "Scala",
    ".clj": "Clojure", ".cljs": "Clojure", ".cljc": "Clojure", ".edn": "Clojure",
    ".groovy": "Groovy / Gradle", ".gradle": "Groovy / Gradle",
    ".c": "C / C++ / Objective-C", ".h": "C / C++ / Objective-C", ".cc": "C / C++ / Objective-C",
    ".cpp": "C / C++ / Objective-C", ".hpp": "C / C++ / Objective-C", ".cxx": "C / C++ / Objective-C",
    ".hh": "C / C++ / Objective-C", ".m": "C / C++ / Objective-C", ".mm": "C / C++ / Objective-C",
    ".rs": "Rust", ".cs": "C#", ".php": "PHP", ".phtml": "PHP",
    ".rb": "Ruby", ".rake": "Ruby", ".gemspec": "Ruby", ".swift": "Swift", ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir",
    ".sh": "Bash / Zsh", ".bash": "Bash / Zsh", ".zsh": "Bash / Zsh",
    ".ps1": "PowerShell", ".bat": "Windows (bat / cmd)", ".cmd": "Windows (bat / cmd)",
    ".sql": "SQL", ".ipynb": "Jupyter",
}
# etiqueta interna de lenguajes.py -> nombre mostrado
_TAG_NOMBRE = {"rust": "Rust", "csharp": "C#", "php": "PHP", "ruby": "Ruby", "swift": "Swift",
               "kotlin": "Kotlin", "c": "C / C++ / Objective-C", "groovy": "Groovy / Gradle"}
_TIPOS_LENGUAJE = {"python", "js", "go", "java", "otro", "shell", "sql"}

# grupo de reglas -> (qué busca ES, qué busca EN). Un grupo nuevo sin línea aquí sale con su nombre.
_BUSCA = {
    "codigo": ("RSA, curvas elípticas, DH, DSA, SHA-1, MD5, TLS viejo y llaves PEM en el código, y si ya usas algo postcuántico.",
               "RSA, elliptic curves, DH, DSA, SHA-1, MD5, old TLS and PEM keys in code, and whether you already use something post-quantum."),
    "simetrico": ("DES, 3DES, RC4, RC2, Blowfish y el modo ECB en el código de todos los lenguajes (solo llamadas y nombres de cifrado conocidos).",
                  "DES, 3DES, RC4, RC2, Blowfish and ECB mode in code in every language (only well-known calls and cipher names)."),
    "maluso": ("Cifrado bien elegido pero mal usado en Python, Java, Node y Go: IV o nonce fijo, sal fija y llave escrita en el código (el valor nunca se muestra).",
               "Well-chosen encryption used wrongly in Python, Java, Node and Go: fixed IV or nonce, fixed salt and a key written in the code (the value is never shown)."),
    "lenguajes": ("Las mismas llamadas de criptografía, con las funciones propias de cada lenguaje.",
                  "The same cryptography calls, using each language's own functions."),
    "dependencias": ("Librerías de criptografía clásica o de borrador en tus dependencias, SBOM y Dockerfile; y las postcuánticas, en verde.",
                     "Classical or draft cryptography libraries in your dependencies, SBOMs and Dockerfiles; post-quantum ones show in green."),
    "iac": ("nginx, Apache, HAProxy, sshd, openssl.cnf, Kubernetes, Terraform y nube: protocolos TLS viejos, cifrados débiles y si falta un grupo ML-KEM.",
            "nginx, Apache, HAProxy, sshd, openssl.cnf, Kubernetes, Terraform and cloud: old TLS protocols, weak ciphers and a missing ML-KEM group."),
    "movil": ("Android, iOS, Dockerfile, docker-compose y Helm: tráfico sin cifrar, validación apagada y llaves en la configuración.",
              "Android, iOS, Dockerfile, docker-compose and Helm: unencrypted traffic, validation turned off and keys in configuration."),
    "servicios": ("Correo (Postfix, Dovecot), bases de datos, Redis y Java: TLS apagado o viejo y si falta el grupo híbrido.",
                  "Mail (Postfix, Dovecot), databases, Redis and Java: TLS off or old, and a missing hybrid group."),
    "malla": ("Istio, Envoy, Linkerd, Traefik y Caddy: versión mínima de TLS, cifrados y grupos de intercambio.",
              "Istio, Envoy, Linkerd, Traefik and Caddy: minimum TLS version, ciphers and key exchange groups."),
    "scripts": ("Bash, PowerShell, Makefile, SQL y cuadernos Jupyter: comandos que generan llaves viejas o apagan la verificación.",
                "Bash, PowerShell, Makefile, SQL and Jupyter notebooks: commands that create old keys or turn off verification."),
    "jwt": ("Tokens JWT y llaves en la configuración de tus apps (JWKS, Keycloak, Auth0): algoritmo de firma; los secretos siempre se ocultan.",
            "JWT tokens and keys in your app configuration (JWKS, Keycloak, Auth0): signing algorithm; secrets are always hidden."),
    "almacenes": ("Archivos PKCS#12, JKS, PEM y DER: qué algoritmo guardan (sus llaves privadas nunca se leen).",
                  "PKCS#12, JKS, PEM and DER files: which algorithm they hold (their private keys are never read)."),
    "tls": ("La versión de TLS que acepta cada servidor y si ofrece el intercambio híbrido con ML-KEM.",
            "The TLS version each server accepts and whether it offers the hybrid ML-KEM exchange."),
    "certificados": ("Algoritmo de llave y de firma de los certificados, la cadena y los días para vencer.",
                     "Key and signature algorithm of the certificates, the chain and the days until expiry."),
    "ssh": ("El intercambio de llaves y la llave del servidor SSH: si es clásica o ya postcuántica.",
            "The SSH key exchange and host key: classical or already post-quantum."),
    "dns": ("Los algoritmos de DNSSEC de tu dominio (solo si pides --dns).",
            "The DNSSEC algorithms of your domain (only with --dns)."),
    "correo": ("Los servidores de correo del dominio: STARTTLS, versión de TLS, ML-KEM, MTA-STS y TLS-RPT.",
               "The domain's mail servers: STARTTLS, TLS version, ML-KEM, MTA-STS and TLS-RPT."),
    "web": ("Una sola petición HEAD por HTTPS: cabecera HSTS y si anuncia HTTP/3 (solo con --web).",
            "A single HEAD request over HTTPS: the HSTS header and whether it advertises HTTP/3 (only with --web)."),
    "alertas": ("Credenciales digitales vencidas o por vencer y algoritmos vulnerables nuevos desde la revisión anterior.",
                "Expired or soon-to-expire certificates and new vulnerable algorithms since the previous scan."),
    "proveedores": ("Proveedores conocidos (facturación, banco, correo, nube) y si ya tienen plan postcuántico.",
                    "Known providers (e-invoicing, bank, mail, cloud) and whether they already have a post-quantum plan."),
}
_CODIGO = ["simetrico", "maluso", "dependencias", "iac", "movil", "servicios", "malla", "scripts", "jwt", "almacenes"]
_RED = ["tls", "certificados", "ssh", "dns", "correo", "web"]
_OTROS = ["alertas", "proveedores"]
_LENG_GRUPOS = ["codigo", "lenguajes"]

T = {
    "es": {
        "lang": "es", "otra": "en/what-we-scan.html", "otra_lang": "English", "inicio": "index.html",
        "skip": "Saltar al contenido", "nav": "Navegación",
        "title": "Qué revisa el escáner", "desc": "Lenguajes, archivos de configuración y servicios de red que revisa el escáner, con cuántas reglas hay por familia.",
        "h1": "Qué revisa el escáner",
        "lead": "Tu código nunca sale de tu computadora. El escáner solo mira: esta lista sale directo de sus reglas, así que siempre está al día.",
        "total": "Hoy hay <strong>{n} reglas</strong> en {g} familias. Cada fila dice qué busca y cuántas reglas tiene.",
        "h_leng": "Lenguajes de programación", "p_leng": "Busca RSA, curvas elípticas y otra criptografía vieja en estos archivos. {com} reglas comunes sirven para todos y hay {pro} reglas propias de cada lenguaje (las que tienen se muestran en la tabla).",
        "c_leng": "Lenguaje", "c_ext": "Extensiones", "c_reg": "Reglas propias", "comunes": "comunes",
        "h_cfg": "Configuración, nube y dependencias", "p_cfg": "Servidores, nube, Kubernetes, malla de servicios, scripts, móvil, SBOM, JWT y almacenes de llaves.",
        "p_ext": "Extensiones de configuración y de llaves que lee: {l}.", "p_nom": "Nombres de archivo especiales: {l}.",
        "c_fam": "Familia", "c_busca": "Qué busca", "c_n": "Reglas",
        "h_red": "Red: servidores y dominios", "p_red": "Solo lo que tú escribes (servidores propios o con permiso); por defecto no se conecta a nada.",
        "p_st": "Con STARTTLS también revisa: {l}.", "p_cap": "También lee una captura de red propia (<code>pqc-scan captura</code>, pcap o pcapng, incluido QUIC/HTTP3) sin conectarse a nada.",
        "h_otros": "Alertas y proveedores", "p_otros": "Avisos que se arman con lo anterior.",
        "aviso": "Inventario y plan de migración; no es una certificación ni garantía de cumplimiento legal.",
        "regen": "Esta página se genera con <code>{c}</code>. Todas las reglas, una por una, están en <code>escaner/REGLAS.md</code>.",
        "pie": "Borrador local, sin cookies, sin analítica y sin recursos externos.", "otros_leng": "Otros",
    },
    "en": {
        "lang": "en", "otra": "../que-revisa.html", "otra_lang": "Español", "inicio": "index.html",
        "skip": "Skip to content", "nav": "Navigation",
        "title": "What the scanner checks", "desc": "Programming languages, configuration files and network services the scanner checks, with how many rules there are per family.",
        "h1": "What the scanner checks",
        "lead": "Your code never leaves your computer. The scanner only looks: this list comes straight from its rules, so it is always up to date.",
        "total": "Today there are <strong>{n} rules</strong> in {g} families. Each row says what it looks for and how many rules it has.",
        "h_leng": "Programming languages", "p_leng": "It looks for RSA, elliptic curves and other old cryptography in these files. {com} common rules apply to all of them, plus {pro} rules of their own for specific languages (shown in the table).",
        "c_leng": "Language", "c_ext": "Extensions", "c_reg": "Own rules", "comunes": "common",
        "h_cfg": "Configuration, cloud and dependencies", "p_cfg": "Servers, cloud, Kubernetes, service mesh, scripts, mobile, SBOM, JWT and key stores.",
        "p_ext": "Configuration and key file extensions it reads: {l}.", "p_nom": "Special file names: {l}.",
        "c_fam": "Family", "c_busca": "What it looks for", "c_n": "Rules",
        "h_red": "Network: servers and domains", "p_red": "Only what you type (your own servers or with permission); by default it connects to nothing.",
        "p_st": "With STARTTLS it also checks: {l}.", "p_cap": "It also reads a capture of your own network traffic (<code>pqc-scan captura</code>, pcap or pcapng, including QUIC/HTTP3) without connecting to anything.",
        "h_otros": "Alerts and providers", "p_otros": "Notices built from the checks above.",
        "aviso": "Inventory and migration plan; not a certification or a guarantee of legal compliance.",
        "regen": "This page is generated with <code>{c}</code>. Every rule, one by one, is in <code>escaner/REGLAS.md</code>.",
        "pie": "Local draft, no cookies, no analytics and no external resources.", "otros_leng": "Other",
    },
}

_CSS = """:root{--bg:#fff;--fg:#14202b;--mut:#4b5b69;--card:#f3f6f9;--bd:#d3dce4;--ac:#0b5cad;--r:#b3261e;--y:#8a5a00;--g:#1b6e3a}
@media(prefers-color-scheme:dark){:root{--bg:#0e141a;--fg:#e8eef3;--mut:#a9b8c5;--card:#17202a;--bd:#2c3b49;--ac:#7db8f5;--r:#ff8a80;--y:#ffd166;--g:#7fd99a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:1.05rem/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--ac)}a:focus-visible,button:focus-visible,summary:focus-visible{outline:3px solid var(--ac);outline-offset:2px}
.skip{position:absolute;left:-999px}.skip:focus{left:8px;top:8px;background:var(--bg);padding:.5rem;z-index:9}
header,main,footer{max-width:46rem;margin:0 auto;padding:0 1.25rem}
nav{display:flex;justify-content:space-between;gap:1rem;padding:1rem 0;font-weight:600}
h1{font-size:clamp(2.2rem,7vw,3.6rem);line-height:1.1;margin:2rem 0 1rem}
h2{font-size:1.6rem;margin:0 0 .5rem}section{padding:2rem 0;border-top:1px solid var(--bd)}
.lead{font-size:1.25rem;color:var(--mut)}.card{background:var(--card);border:1px solid var(--bd);border-radius:.75rem;padding:1rem 1.25rem}
code{background:var(--card);padding:.1rem .35rem;border-radius:.3rem}
.tabla{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.95rem}th,td{text-align:left;vertical-align:top;padding:.45rem .6rem;border-bottom:1px solid var(--bd)}th{color:var(--mut)}td.n{text-align:right;white-space:nowrap}
.aviso{font-weight:600}footer{padding:2rem 1.25rem;color:var(--mut)}
"""


def _e(t: str) -> str:
    return html.escape(t, quote=False)


def datos() -> dict:
    """Todo lo que lleva la página, sacado del código del escáner (sin texto escrito a mano de por medio)."""
    cat = _reglas.catalogo()
    por_grupo: dict[str, int] = {}
    for r in cat:
        por_grupo[r["grupo"]] = por_grupo.get(r["grupo"], 0) + 1
    nombres = {g: (es, en) for g, es, en in _reglas._GRUPOS}

    # una regla con varios lenguajes cuenta en cada uno; una misma regla repetida (TODAS ⊂ TODAS_LENG) no se duplica
    vistos, propias = set(), {}  # type: ignore[var-annotated]
    for r in list(_reglas._R.TODAS) + list(_leng.TODAS_LENG):
        if r.id in vistos:
            continue
        vistos.add(r.id)
        for tag in r.lenguajes:
            n = _TAG_NOMBRE.get(tag, tag.capitalize())
            propias[n] = propias.get(n, 0) + 1

    leng: dict[str, list[str]] = {}
    config_ext, cert_ext = [], []
    for ext, tipo in sorted(_esc.EXTENSIONES.items()):
        if tipo in _TIPOS_LENGUAJE or ext in _LENG_NOMBRE:
            leng.setdefault(_LENG_NOMBRE.get(ext, "*"), []).append(ext)
        elif tipo == "config":
            config_ext.append(ext)
        else:
            cert_ext.append(ext)
    for ext, tag in _leng.POR_EXTENSION.items():  # lenguajes que solo están en lenguajes.py
        n = _LENG_NOMBRE.get(ext) or _TAG_NOMBRE.get(tag, tag.capitalize())
        if ext not in leng.get(n, []):
            leng.setdefault(n, []).append(ext)
    leng = {k: sorted(v) for k, v in leng.items()}
    nombres_esp = sorted(n for n in _esc.NOMBRES if n not in ("rakefile",))
    if _ossl.es_openssl_cnf("openssl.cnf") and "openssl.cnf" not in nombres_esp:  # R27.1: se reconoce por patrón, no por lista
        nombres_esp = sorted(nombres_esp + ["openssl.cnf"])
    return {"total": len(cat), "grupos": por_grupo, "nombres": nombres, "propias": propias, "leng": leng,
            "config_ext": config_ext + cert_ext, "nombres_esp": nombres_esp, "starttls": list(_st.PROTOCOLOS)}


def _filas_grupos(d: dict, ids: list[str], i: int, t: dict) -> str:
    f = []
    for g in ids:
        if g not in d["grupos"]:
            continue
        nombre = d["nombres"][g][i]
        busca = _BUSCA.get(g, (nombre, nombre))[i]
        f.append(f"<tr><td>{_e(nombre)}</td><td>{_e(busca)}</td><td class=\"n\">{d['grupos'][g]}</td></tr>")
    return "\n".join(f)


def _tabla(cab: tuple, filas: str) -> str:
    th = "".join(f"<th scope=\"col\">{_e(c)}</th>" for c in cab)
    return f"<div class=\"tabla\"><table>\n<tr>{th}</tr>\n{filas}\n</table></div>"


def pagina(idioma: str, d: dict | None = None) -> str:
    d = d or datos()
    t = T[idioma]
    i = 0 if idioma == "es" else 1
    conocidos = set(_LENG_GRUPOS + _CODIGO + _RED + _OTROS)
    extra = [g for g in d["grupos"] if g not in conocidos]  # grupos nuevos de otras ramas: salen en configuración
    comunes = sum(d["grupos"].get(g, 0) for g in _LENG_GRUPOS if g == "codigo")
    # lenguajes
    filas = []
    for nombre in sorted(d["leng"], key=lambda n: (n == "*", n.lower())):
        etiqueta = t["otros_leng"] if nombre == "*" else nombre
        n = d["propias"].get(nombre)
        filas.append(f"<tr><td>{_e(etiqueta)}</td><td><code>{_e(' '.join(d['leng'][nombre]))}</code></td>"
                     f"<td class=\"n\">{n if n else t['comunes']}</td></tr>")
    tabla_leng = _tabla((t["c_leng"], t["c_ext"], t["c_reg"]), "\n".join(filas))
    n_leng_reglas = d["grupos"].get("lenguajes", 0)
    cab3 = (t["c_fam"], t["c_busca"], t["c_n"])
    tabla_cfg = _tabla(cab3, _filas_grupos(d, _CODIGO + extra, i, t))
    tabla_red = _tabla(cab3, _filas_grupos(d, _RED, i, t))
    tabla_otros = _tabla(cab3, _filas_grupos(d, _OTROS, i, t))
    ext = " ".join(d["config_ext"])
    S = [
        f"<section style=\"border:0\"><h1>{_e(t['h1'])}</h1><p class=\"lead\">{_e(t['lead'])}</p>",
        f"<p>{t['total'].format(n=d['total'], g=len(d['grupos']))}</p></section>",
        f"<section id=\"lenguajes\"><h2>{_e(t['h_leng'])}</h2><p>{t['p_leng'].format(com=comunes, pro=n_leng_reglas)}</p>{tabla_leng}</section>",
        f"<section id=\"archivos\"><h2>{_e(t['h_cfg'])}</h2><p>{_e(t['p_cfg'])}</p>"
        f"<p>{t['p_ext'].format(l='<code>' + _e(ext) + '</code>')}</p>"
        f"<p>{t['p_nom'].format(l='<code>' + _e(' '.join(d['nombres_esp'])) + '</code>')}</p>{tabla_cfg}</section>",
        f"<section id=\"red\"><h2>{_e(t['h_red'])}</h2><p>{_e(t['p_red'])}</p>"
        f"<p>{t['p_st'].format(l='<code>' + _e(' '.join(d['starttls'])) + '</code>')}</p><p>{t['p_cap']}</p>{tabla_red}</section>",
        f"<section id=\"otros\"><h2>{_e(t['h_otros'])}</h2><p>{_e(t['p_otros'])}</p>{tabla_otros}</section>",
        f"<section id=\"aviso\"><p class=\"aviso card\">{_e(t['aviso'])}</p><p>{t['regen'].format(c=COMANDO)}</p></section>",
    ]
    return (f"<!DOCTYPE html>\n<html lang=\"{t['lang']}\">\n<head>\n<meta charset=\"utf-8\">\n"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n"
            f"<title>{_e(t['title'])} | Tepantli</title>\n<meta name=\"description\" content=\"{html.escape(t['desc'])}\">\n"
            f"<style>\n{_CSS}</style>\n</head>\n<body>\n<a class=\"skip\" href=\"#main\">{_e(t['skip'])}</a>\n"
            f"<header><nav aria-label=\"{_e(t['nav'])}\"><a href=\"{t['inicio']}\">Tepantli</a>"
            f"<a href=\"{t['otra']}\" hreflang=\"{'en' if idioma == 'es' else 'es'}\">{t['otra_lang']}</a></nav></header>\n"
            "<main id=\"main\">\n" + "\n".join(S) + f"\n</main>\n<footer><p>{_e(t['pie'])}</p></footer>\n</body>\n</html>\n")


def main() -> int:
    d = datos()
    for idioma, ruta in SALIDAS.items():
        ruta.write_text(pagina(idioma, d), encoding="utf-8")
        print("escrito", ruta.relative_to(RAIZ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
