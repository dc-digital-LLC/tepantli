"""Prompts MCP (prompts/list y prompts/get) y bloque de instrucciones para CLAUDE.md / AGENTS.md.

Son solo texto: no leen archivos ni usan la red. Le dicen a la IA del programador
cómo usar las herramientas de pqc-scan y que nada se aplica sin aprobación.
"""
from __future__ import annotations

PROMPTS = [
    {
        "name": "migrar-proyecto",
        "title": "Migrar este proyecto a criptografía postcuántica",
        "description": "Flujo guiado: escanear, priorizar rojos, sugerir cambio, pedir aprobación, reverificar y dar la prueba.",
        "arguments": [
            {"name": "ruta", "description": "Carpeta o archivo dentro de la raíz (por defecto '.').", "required": False},
            {"name": "idioma", "description": "'es' (por defecto) o 'en'.", "required": False},
        ],
    },
    {
        "name": "explicar-al-dueno",
        "title": "Explicar el resultado al dueño del negocio",
        "description": "Resumen sin palabras técnicas del último escaneo: semáforo, qué importa, qué hacer y quién.",
        "arguments": [
            {"name": "idioma", "description": "'es' (por defecto) o 'en'.", "required": False},
        ],
    },
]

_MIGRAR = {
    "es": """Quiero migrar «{ruta}» a criptografía postcuántica con las herramientas de pqc-scan. Sigue estos pasos en orden:

1. Llama `escanear` con ruta "{ruta}". No pidas fragmentos de código (`incluir_fragmento`) salvo que de verdad los necesites.
2. Prioriza: primero los hallazgos rojos, luego los amarillos. Dime el semáforo y una lista corta con archivo, línea y algoritmo.
3. Para el primer rojo llama `sugerir_cambio` (archivo y línea). Si es configuración TLS, `arreglar_tls` sin `aplicar` te da el diff propuesto; para PostgreSQL, Redis, Postfix, Dovecot o MariaDB usa `arreglos_servicios` (solo propone).
4. Muéstrame el cambio que propones y ESPERA MI APROBACIÓN. No edites archivos ni uses `aplicar=true` sin que yo lo apruebe, y hazlo primero en una rama o copia.
5. Con mi aprobación, aplica el cambio. Cambia el algoritmo (por ejemplo a ML-KEM, ML-DSA o SLH-DSA, o a una política TLS con ML-KEM), no solo el tamaño de la llave: subir RSA de 2048 a 3072 no quita el riesgo.
6. Llama `reverificar` y enséñame qué se arregló, qué cambió, qué sigue y qué apareció, con la huella de la prueba. La prueba final la da `reverificar`, no tu opinión.
7. Repite con el siguiente rojo.

Reglas: mi código no sale de esta computadora; no uses la red; la prueba es un resumen técnico, no una certificación ni garantía de cumplimiento legal.""",
    "en": """I want to migrate "{ruta}" to post-quantum cryptography using the pqc-scan tools. Follow these steps in order:

1. Call `escanear` with ruta "{ruta}". Do not ask for code fragments (`incluir_fragmento`) unless you truly need them.
2. Prioritize: red findings first, then yellow. Tell me the traffic light and a short list with file, line and algorithm.
3. For the first red finding call `sugerir_cambio` (file and line). For TLS configuration, `arreglar_tls` without `aplicar` returns the proposed diff; for PostgreSQL, Redis, Postfix, Dovecot or MariaDB use `arreglos_servicios` (propose-only).
4. Show me the change you propose and WAIT FOR MY APPROVAL. Do not edit files or use `aplicar=true` without my approval, and do it on a branch or copy first.
5. With my approval, apply the change. Change the algorithm (for example to ML-KEM, ML-DSA or SLH-DSA, or to a TLS policy with ML-KEM), not just the key size: moving RSA from 2048 to 3072 does not remove the risk.
6. Call `reverificar` and show me what was fixed, what changed, what remains and what appeared, with the proof fingerprint. The final proof comes from `reverificar`, not from your opinion.
7. Repeat with the next red finding.

Rules: my code does not leave this computer; do not use the network; the proof is a technical summary, not a certification or a guarantee of legal compliance.""",
}

_DUENO = {
    "es": """Explícale el resultado de pqc-scan al dueño del negocio, que no es técnico.

1. Llama `escanear` (sin fragmentos de código) o usa el último resultado.
2. Escribe una sola página en español sencillo, sin siglas ni palabras técnicas (di «candados digitales viejos» en vez de nombres de algoritmos, salvo que el dueño pregunte).
3. Incluye: el semáforo (verde, amarillo o rojo) en una frase; las 3 cosas más importantes; qué hay que hacer y quién lo hace (el equipo técnico o un proveedor); y qué ya se arregló si hay una prueba de `reverificar`.
4. No prometas cumplimiento legal ni uses la palabra «certificado» como garantía: es una revisión técnica, no una certificación.
5. No incluyas código ni datos que no estén en el resultado.""",
    "en": """Explain the pqc-scan result to the business owner, who is not technical.

1. Call `escanear` (without code fragments) or reuse the latest result.
2. Write a single page in plain English, with no acronyms or technical jargon (say "old digital locks" instead of algorithm names unless the owner asks).
3. Include: the traffic light (green, yellow or red) in one sentence; the 3 most important things; what must be done and who does it (the tech team or a vendor); and what is already fixed if there is a `reverificar` proof.
4. Do not promise legal compliance or present this as a certification: it is a technical review.
5. Do not include code or data that is not in the result.""",
}


class PromptNoExiste(Exception):
    pass


def obtener(nombre: str, argumentos: dict) -> dict:
    idioma = argumentos.get("idioma") or "es"
    if idioma not in ("es", "en"):
        raise ValueError("'idioma' debe ser 'es' o 'en'")
    if nombre == "migrar-proyecto":
        ruta = argumentos.get("ruta") or "."
        if not isinstance(ruta, str) or "\n" in ruta or len(ruta) > 300:
            raise ValueError("'ruta' no es válida")
        texto = _MIGRAR[idioma].format(ruta=ruta)
        descripcion = PROMPTS[0]["description"]
    elif nombre == "explicar-al-dueno":
        texto = _DUENO[idioma]
        descripcion = PROMPTS[1]["description"]
    else:
        raise PromptNoExiste(nombre)
    return {"description": descripcion,
            "messages": [{"role": "user", "content": {"type": "text", "text": texto}}]}


_BLOQUE = {
    "es": """## Criptografía postcuántica con pqc-scan (conector MCP)

Este proyecto usa el servidor MCP `pqc-scan` (corre en esta computadora, sin red; el código no sale de aquí).

- Recomendado para empezar: arranca el servidor con `pqc-scan mcp --raiz . --solo-lectura` (no escribe nada; `arreglar_tls` y `arreglos_pendientes` solo proponen). `arreglos_servicios` nunca escribe (sin `aplicar`). `doctor` y `gancho_probar` revisan la instalación y el gancho de commit, también en solo lectura.
- Proyectos grandes: `escanear` trae páginas (rojos primero) con el resumen completo; pide página por página con `cursor` y trabaja los rojos antes de pedir más. Si dice `parcial: true`, el resultado está incompleto: afina la ruta o sube `tiempo_max`.
- Para migrar: `escanear` → prioriza los rojos → `sugerir_cambio` → muestra el cambio y **espera mi aprobación** → aplica → `reverificar`. También está el prompt `migrar-proyecto`.
- **Nunca apliques un cambio (ni uses `aplicar=true` en `arreglar_tls`) sin mi aprobación explícita.** Trabaja en una rama o copia.
- Cambia el algoritmo (ML-KEM, ML-DSA, SLH-DSA o política TLS con ML-KEM), no solo el tamaño de llave: RSA 3072 sigue siendo riesgo.
- La prueba final la da `reverificar` (conteos antes/después y huella SHA-256). No digas que quedó "listo" sin esa prueba.
- No pidas fragmentos de código (`incluir_fragmento`) salvo que sea necesario.
- La prueba es un resumen técnico: no es una certificación ni garantiza cumplimiento legal.""",
    "en": """## Post-quantum cryptography with pqc-scan (MCP connector)

This project uses the `pqc-scan` MCP server (runs on this computer, no network; code does not leave it).

- Recommended to start: run the server as `pqc-scan mcp --raiz . --solo-lectura` (read-only: it writes nothing; `arreglar_tls` and `arreglos_pendientes` only propose). `arreglos_servicios` never writes (no `aplicar`). `doctor` and `gancho_probar` check the install and the commit hook, also read-only.
- Large projects: `escanear` returns pages (red first) with the full summary; ask page by page with `cursor` and work the red findings before asking for more. If it says `parcial: true` the result is incomplete: narrow the path or raise `tiempo_max`.
- To migrate: `escanear` → prioritize red findings → `sugerir_cambio` → show the change and **wait for my approval** → apply → `reverificar`. The `migrar-proyecto` prompt does this too.
- **Never apply a change (or use `aplicar=true` in `arreglar_tls`) without my explicit approval.** Work on a branch or copy.
- Change the algorithm (ML-KEM, ML-DSA, SLH-DSA or a TLS policy with ML-KEM), not just the key size: RSA 3072 is still a risk.
- The final proof comes from `reverificar` (before/after counts and SHA-256 fingerprint). Do not say it is "done" without that proof.
- Do not ask for code fragments (`incluir_fragmento`) unless necessary.
- The proof is a technical summary: it is not a certification and does not guarantee legal compliance.""",
}


def bloque_instrucciones(idioma: str = "es") -> str:
    if idioma not in _BLOQUE:
        raise ValueError("idioma debe ser 'es' o 'en'")
    return _BLOQUE[idioma] + "\n"
