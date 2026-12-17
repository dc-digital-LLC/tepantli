"""Resumen de una página para el dueño del negocio.

Recibe uno o varios resultados de pqc-scan (formato de modelo.py) y devuelve
un diccionario con: semáforo general, una frase sencilla y los 3 problemas más
importantes, ya agrupados (10 líneas con MD5 = 1 problema), cada uno con qué
pasa, por qué importa, qué hacer, quién lo hace y qué tan difícil es.

Todo escrito desde cero, solo biblioteca estándar.
"""
from __future__ import annotations

import datetime as _dt
import re

from .. import desconocido as _desc
from . import plan as _plan
from . import resumen_en as _en
from . import textos as _tx
from .plan import coincide as _coincide, donde as _donde, familia as _familia, juntar as _juntar  # noqa: F401

AVISO = _tx.AVISO["resumen"]["es"]
NIVELES = ("verde", "amarillo", "rojo")
MAX_PROBLEMAS = 3
MAX_DONDE = 4

# Catálogo por familia de regla. Los textos no usan siglas sin explicar.
# {n} = cuántos lugares; {lugares} = "N lugar(es)".
_CATALOGO: dict[str, dict] = {
    "NUBE": dict(
        titulo="Conexión de su sitio en la nube sin protección contra computadoras cuánticas",
        que_pasa=("La entrada de su sitio en AWS (el balanceador de carga) usa una política de seguridad que "
                  "todavía no incluye protección contra computadoras cuánticas."),
        importa=("Alguien puede grabar hoy el tráfico de sus clientes y abrirlo en unos años, cuando existan "
                 "esas computadoras. Es la puerta que ve todo el público, por eso va primero."),
        hacer=("Cambiar en la configuración de AWS la política de seguridad de esa entrada por una que "
               "incluya protección postcuántica (las que en su nombre llevan «PQ»). Es un cambio de una línea; "
               "se prueba primero en un ambiente de pruebas."),
        quien="El equipo técnico", dificultad="mediano", peso=25),
    "RSA": dict(
        titulo="Candado digital de tipo RSA",
        que_pasa=("Su sistema usa el candado digital de tipo RSA (una forma de proteger información y firmar "
                  "documentos) en {lugares}."),
        importa=("Una computadora cuántica lo podría abrir o falsificar en el futuro. Lo que se proteja hoy "
                 "con él podría leerse después."),
        hacer=("Elegir con el equipo qué uso es real (proteger datos o firmar) y cambiarlo por el candado "
               "nuevo aprobado por el gobierno de EUA (ML-KEM para proteger, ML-DSA para firmar) cuando sus "
               "herramientas lo permitan. Mientras tanto, anotar dónde está."),
        quien="El equipo técnico", dificultad="difícil", peso=0),
    "ECC": dict(
        titulo="Candado digital de curvas elípticas",
        que_pasa=("Su sistema usa un candado digital de «curvas elípticas» (otra forma muy común de proteger "
                  "información) en {lugares}."),
        importa="Una computadora cuántica lo podría romper en el futuro.",
        hacer=("Cambiarlo por el candado nuevo aprobado por el gobierno de EUA (ML-KEM para proteger, ML-DSA para "
               "firmar), o por una versión combinada de lo viejo y lo nuevo."),
        quien="El equipo técnico", dificultad="mediano", peso=0),
    "DH": dict(
        titulo="Intercambio de llaves antiguo (Diffie-Hellman)",
        que_pasa="Su sistema usa un método antiguo para acordar llaves secretas (Diffie-Hellman) en {lugares}.",
        importa="Una computadora cuántica lo podría romper; los de llaves cortas ya se pueden atacar hoy.",
        hacer="Cambiarlo por el método nuevo aprobado (ML-KEM), o por una versión combinada de lo viejo y lo nuevo.",
        quien="El equipo técnico", dificultad="mediano", peso=0),
    "DSA": dict(
        titulo="Firma digital antigua (DSA)",
        que_pasa="Su sistema usa una firma digital antigua llamada DSA en {lugares}.",
        importa="Está en desuso y una computadora cuántica la podría falsificar.",
        hacer="Cambiarla por la firma nueva aprobada (ML-DSA).",
        quien="El equipo técnico", dificultad="mediano", peso=0),
    "SHA1": dict(
        titulo="Huella digital débil (SHA-1)",
        que_pasa=("Su sistema usa SHA-1, un método para sacar la «huella» de un archivo o dato, en {lugares}. "
                  "Ya está roto: se pueden fabricar dos datos distintos con la misma huella."),
        importa="Si se usa para confiar en algo (firmas, contraseñas), un atacante podría engañar al sistema.",
        hacer=("Cambiarlo por SHA-256 o más fuerte. Si solo se usa para reconocer archivos y no para "
               "seguridad, es de poca urgencia; el equipo lo marca como revisado."),
        quien="El equipo técnico", dificultad="fácil", peso=-60),
    "MD5": dict(
        titulo="Huella digital débil (MD5) en {lugares}",
        que_pasa=("Su sistema usa MD5, un método viejo para sacar la «huella» de un dato o archivo, en "
                  "{lugares}. Ya está roto: se pueden fabricar dos datos distintos con la misma huella."),
        importa=("Si solo es una huella para reconocer archivos o facturas, el riesgo es bajo. Si alguien "
                 "confía en ella para seguridad, sí sería un problema."),
        hacer=("Que el equipo revise cada lugar: si es solo para reconocer datos, lo marca como revisado; si "
               "es para seguridad, lo cambia por SHA-256 (un método actual y fuerte)."),
        quien="El equipo técnico", dificultad="fácil", peso=-60),
    "OSSL": dict(
        titulo="Pruebas internas con candado RSA",
        que_pasa=("Unos scripts de prueba crean credenciales digitales de tipo RSA (el candado digital "
                  "tradicional) en {lugares}. Por el nombre del archivo parecen ser solo ensayos internos; el equipo debe confirmarlo."),
        importa="Si de verdad son solo ensayos, no afectan a sus clientes, pero conviene que usen lo nuevo.",
        hacer="Cambiar los scripts para que prueben también con la firma nueva aprobada (ML-DSA) cuando su herramienta lo permita.",
        quien="El equipo técnico", dificultad="fácil", peso=-40),
    "PEM": dict(
        titulo="Credenciales digitales guardadas sin revisar",
        que_pasa=("Hay archivos con credenciales o llaves digitales guardados en {lugares}, y desde afuera "
                  "no se puede ver qué tipo de candado usan."),
        importa="Si fueran de tipo viejo (RSA o curvas elípticas), habría que cambiarlas más adelante.",
        hacer="Revisarlas con la herramienta de Tepantli y confirmar que no son llaves privadas reales.",
        quien="El equipo técnico", dificultad="fácil", peso=-10),
    "SSH": dict(
        titulo="Acceso remoto a servidores con llaves antiguas",
        que_pasa="Hay llaves de acceso remoto (SSH) de tipo antiguo en {lugares}.",
        importa="Quien tenga acceso a un servidor lo controla; las llaves viejas podrían romperse en el futuro.",
        hacer="Estrenar llaves de tipo nuevo y activar el intercambio combinado en los servidores.",
        quien="El equipo técnico", dificultad="fácil", peso=10),
    "JWT": dict(
        titulo="Sesiones de usuarios firmadas con candado antiguo",
        que_pasa="Las «pases» que mantienen abierta la sesión de sus usuarios (JWT) se firman con RSA o curvas en {lugares}.",
        importa="Quien falsifique la firma podría entrar como cualquier usuario.",
        hacer="Cambiar el tipo de firma cuando su herramienta lo permita; mientras tanto, acortar su duración.",
        quien="El equipo técnico", dificultad="mediano", peso=0),
    "TLS": dict(
        titulo="Conexión segura de un servidor público sin protección cuántica",
        que_pasa=("Un servidor al que entra el público usa una versión de conexión segura (TLS) que no tiene "
                  "protección contra computadoras cuánticas, en {lugares}."),
        importa="Alguien puede grabar hoy esa comunicación y abrirla en el futuro. Es lo que más ve el público.",
        hacer=("Actualizar el servidor para que use la conexión combinada nueva (en términos técnicos, X25519MLKEM768) "
               "y quitar versiones viejas. Si el servidor es de un proveedor de hosting, pedírselo a él."),
        quien="El equipo o su proveedor de hosting", dificultad="mediano", peso=30),
    "CERT": dict(
        titulo="Credencial digital de un servidor por vencer o con candado antiguo",
        que_pasa="Una credencial digital de un servidor (la que prueba que su sitio es el suyo) tiene un problema en {lugares}.",
        importa="Si vence, su sitio deja de abrir para los clientes; si usa candado viejo, habrá que cambiarla.",
        hacer="Renovarla antes de que venza y pedir la nueva con el candado actualizado.",
        quien="El equipo o su proveedor de hosting", dificultad="fácil", peso=30),
    "ALERTA": dict(
        titulo="Alerta nueva del escaneo",
        que_pasa="El escaneo marcó una alerta nueva en {lugares}.",
        importa="Es algo que cambió desde la última revisión.",
        hacer="Revisar el detalle de la alerta con el equipo técnico.",
        quien="El equipo técnico", dificultad="mediano", peso=20),
    "DEP": dict(
        titulo="Programas de terceros con protección antigua",
        que_pasa="Su sistema usa programas ajenos (librerías) con protección antigua en {lugares}.",
        importa="Mientras no se actualicen, heredan el riesgo de la protección vieja.",
        hacer="Actualizar esos programas a una versión con protección contra computadoras cuánticas (postcuántica).",
        quien="El equipo técnico", dificultad="mediano", peso=0),
    "PQ": dict(
        titulo="Protección nueva (postcuántica) incompleta",
        que_pasa="Se encontró un uso de protección nueva que está incompleto en {lugares}.",
        importa="Puede dar una falsa sensación de seguridad.",
        hacer="Revisarlo con el equipo técnico.",
        quien="El equipo técnico", dificultad="mediano", peso=0),
    "SIM": dict(
        titulo="Datos cifrados con métodos viejos",
        que_pasa=("Su sistema cifra información con métodos viejos (como DES, 3DES, RC4, Blowfish o el modo ECB) "
                  "en {lugares}."),
        importa=("Varios de ellos ya se pueden romper hoy, sin computadoras cuánticas: quien consiga esos datos "
                 "cifrados podría leerlos."),
        hacer=("Cambiarlos por AES-256 en modo GCM, el método actual, que se considera suficiente también frente a "
               "computadoras cuánticas, y volver a cifrar los datos que ya estén guardados."),
        quien="El equipo técnico", dificultad="mediano", peso=0),
}
# Hallazgos de la red (tepantli/red): servidores que el dueño escribió. Quién lo arregla: hosting, TI o correo.
_CATALOGO.update({
    "CORREO": dict(
        titulo="Correo electrónico del dominio con protección incompleta",
        que_pasa=("El correo de su dominio no está bien protegido entre servidores: falta cifrar la conexión, o faltan "
                  "los avisos públicos que dicen cómo debe recibirse (o no se pudo revisar), en {lugares}."),
        importa=("El correo que le llegue podría leerse o alterarse en el camino, o alguien podría hacerse pasar por su "
                 "dominio. Lo que se grabe hoy también podría abrirse en unos años."),
        hacer=("Pedir a su proveedor de correo que active el cifrado entre servidores y que publique los avisos del "
               "dominio. Si el servidor de correo es propio, lo hace su equipo de TI."),
        quien="Su proveedor de correo o su equipo de TI", dificultad="mediano", peso=20),
    "DNS": dict(
        titulo="Protección del dominio (DNSSEC) incompleta o con candado antiguo",
        que_pasa="La protección de su dominio (DNSSEC) falta, usa un candado antiguo o no se pudo revisar, en {lugares}.",
        importa=("Alguien podría falsificar las respuestas que dicen a dónde lleva su dominio, y una computadora cuántica "
                 "podría falsificar las firmas actuales."),
        hacer=("Pedir a quien administra su dominio (su proveedor de dominio o de hosting) que active DNSSEC o cambie "
               "el algoritmo a uno actual, y vigilar cuándo ofrece firmas postcuánticas."),
        quien="Su proveedor de dominio o de hosting", dificultad="mediano", peso=10),
    "WEB": dict(
        titulo="Sitio web sin la indicación de usar siempre conexión segura",
        que_pasa="Su sitio no le indica al navegador que use siempre HTTPS, o no se pudo revisar, en {lugares}.",
        importa="Al visitar su sitio, alguien en el camino podría forzar la versión sin cifrar.",
        hacer="Activar la indicación de HTTPS obligatorio en la configuración del sitio; su proveedor de hosting suele tener una opción para ello.",
        quien="Su proveedor de hosting o su equipo de TI", dificultad="fácil", peso=20),
    "HIST": dict(
        titulo="Su dominio empeoró desde el escaneo anterior",
        que_pasa="Algo de la protección de su dominio retrocedió desde el escaneo anterior, en {lugares}.",
        importa="Hay más riesgo que antes; suele ser un cambio de configuración o una credencial digital que venció.",
        hacer="Revisar qué cambió desde el escaneo anterior y deshacerlo o corregirlo.",
        quien="Su equipo de TI", dificultad="fácil", peso=25),
    "K8S": dict(
        titulo="Configuración de Kubernetes que no comprueba la identidad del cluster",
        que_pasa="Su configuración de Kubernetes (kubeconfig) no comprueba a quién le habla, en {lugares}.",
        importa="Alguien en medio podría hacerse pasar por el cluster y ver o cambiar lo que le mande.",
        hacer="Quitar la opción que apaga la comprobación y usar la credencial del cluster; si es solo desarrollo local, anotarlo.",
        quien="Su equipo de TI", dificultad="fácil", peso=0),
    "RED": dict(
        titulo="No se pudo conectar a un servidor",
        que_pasa="El escáner no logró conectarse a un servidor que usted indicó, en {lugares}.",
        importa="Sin conexión no se sabe si ese servidor está protegido.",
        hacer="Confirmar que el nombre y el puerto son correctos y que el servidor está encendido; si sigue igual, preguntar a su proveedor de hosting.",
        quien="Su equipo de TI o su proveedor de hosting", dificultad="fácil", peso=0),
    "CAP": dict(
        titulo="Captura de red incompleta",
        que_pasa="La captura de red que se revisó está incompleta o no trae una conexión segura completa, en {lugares}.",
        importa="No se puede revisar bien lo que contenía.",
        hacer="Volver a capturar el tráfico completo, desde el inicio de la conexión.",
        quien="Su equipo de TI", dificultad="fácil", peso=0),
})

_CATALOGO["EXC"] = dict(
    titulo="Una excepción aprobada vence o ya venció", que_pasa="{explicacion}",
    importa="Una excepción vencida deja de ocultar el tema: vuelve a contar en el semáforo.",
    hacer="{arreglo}", quien="Quien aprobó la excepción", dificultad="fácil", peso=0)

_GENERICO = dict(
    titulo="Protección antigua", que_pasa="{explicacion}", importa="Podría dejar de ser segura frente a computadoras cuánticas.",
    hacer="{arreglo}", quien="El equipo técnico", dificultad="mediano", peso=0)


def _suave(texto: str) -> str:
    """El reporte nunca dice «certificado»: se reemplaza por «credencial digital»."""
    return _tx.suave(texto)


def sin_promesas(texto) -> str:
    """Quita del texto ajeno (motivos, notas del plan) las palabras que suenan a promesa."""
    return _tx.neutralizar(_suave("" if texto is None else str(texto)), "es")


def _lugares(n: int, idioma: str = "es") -> str:
    if idioma == "en":
        return _en.lugares(n)
    return "1 lugar" if n == 1 else f"{n} lugares"


def nota_en(clave, motivo, plan: dict | None) -> str:
    """Motivo de proveedor en inglés: nota del plan (`exception_notes_en`), o el motivo si ya viene en inglés."""
    from .eua import neutral
    notas = (plan or {}).get("exception_notes_en", {})
    if clave in notas:
        return neutral(notas[clave])
    if isinstance(motivo, dict):
        return neutral(motivo.get("en") or motivo.get("es") or "")
    motivo = str(motivo)
    return neutral(motivo if motivo.isascii() else f"{motivo} (original note, Spanish)")


def _publico(h: dict) -> bool:
    return h.get("categoria") in ("tls", "certificado", "alerta") or bool(h.get("objetivo"))


def _prioridad(g: dict) -> float:
    base = {"rojo": 300, "amarillo": 200, "verde": 0}[g["nivel"]]
    cat = _CATALOGO.get(g["familia"], _GENERICO)
    extra = cat["peso"]
    if any(_publico(h) for h in g["hallazgos"]):
        extra = max(extra, 30)
    # lo que solo está en pruebas/ejemplos va después de lo de producción, sin desaparecer
    if all(h.get("contexto", "produccion") != "produccion" for h in g["hallazgos"]):
        base -= 100
    return base + extra + min(len(g["hallazgos"]), 20) * 0.1


def _arreglo_generico(quien: str, en: bool) -> str:
    """«Qué hacer» concreto para las familias sin texto propio (nada de «pásale este aviso»)."""
    quien = quien[:1].lower() + quien[1:]   # solo la primera letra: «TI» conserva sus mayúsculas
    if en:
        return (f"Ask {quien} to review each place listed below and write down what it finds: if it is a real use, "
                "plan its change to the new protection; if it is only a test or an example, mark it as reviewed. "
                "Then rescan to confirm.")
    a = ("al " + quien[3:]) if quien.startswith("el ") else f"a {quien}"   # «el área» -> «al área»
    return (f"Pedir {a} que revise cada lugar de la lista de abajo y anote qué encuentra: si es un uso real, "
            "que planee su cambio a la protección nueva; si es solo una prueba o un ejemplo, que lo marque como "
            "revisado. Después, volver a escanear para confirmar.")


# --- O-076: rojo «crítico» (roto hoy) o «alto» (riesgo cuántico) y quién lo arregla -----------------------------
ARREGLA = {
    "es": {"titulo": "Rojos por riesgo cuántico (no están rotos hoy): quién los arregla",
           "intro": ("Estos temas están en rojo porque lo que se graba hoy se podría abrir con una computadora cuántica, "
                     "pero no están rotos hoy: suman a la letra, sin topar. Hoy casi todos los sitios están así; "
                     "se arregla activando X25519MLKEM768."),
           "tu": "Lo arreglas tú (está en tu configuración o en tu código)",
           "proveedor": "Lo arregla tu proveedor (hosting, nube o servicio): pídeselo; si el servidor es tuyo, lo activas tú",
           "etiqueta": {"tu": "lo arreglas tú", "proveedor": "lo arregla tu proveedor"},
           "gravedad_rotulo": "Gravedad",
           "gravedad": {"critico": "crítico: ya está roto hoy (topa la letra en C)",
                        "alto": "alto: riesgo cuántico, no está roto hoy (suma a la letra, sin topar)"}},
    "en": {"titulo": "Red because of quantum risk (not broken today): who fixes them",
           "intro": ("These topics are red because what is recorded today could be opened by a quantum computer, "
                     "but they are not broken today: they add to the grade without capping it. Almost every site is like "
                     "this today; it is fixed by turning on X25519MLKEM768."),
           "tu": "You fix it (it is in your configuration or your code)",
           "proveedor": "Your vendor fixes it (hosting, cloud or service): ask them; if the server is yours, you turn it on",
           "etiqueta": {"tu": "you fix it", "proveedor": "your vendor fixes it"},
           "gravedad_rotulo": "Severity",
           "gravedad": {"critico": "critical: already broken today (caps the grade at C)",
                        "alto": "high: quantum risk, not broken today (adds to the grade without capping it)"}},
}


def _gravedad_y_arregla(p: dict, g: dict, motivo, idioma: str) -> None:
    """Pone `gravedad` (solo en rojos) y, en los rojos «alto» de TLS/grupos sin ML-KEM, la nota del dueño y `arregla`."""
    from .. import semaforo_uso as _uso
    rojos = [h for h in g["hallazgos"] if h.get("nivel") == "rojo"]   # en los de proveedor el tema va en amarillo
    gravs = {_uso.gravedad(h) for h in rojos} - {None}
    if not gravs:
        return
    grav = _uso.CRITICO if _uso.CRITICO in gravs else _uso.ALTO
    if p["nivel"] == "rojo":
        p["gravedad"] = grav
    regla = next((h.get("regla") for h in rojos if h.get("regla") in _uso.REGLAS_TLS_SIN_PQ), None)
    if grav != _uso.ALTO or regla is None:
        return
    nota = _uso.nota_alto(regla, idioma)   # O-077: arreglo propio de TLS 1.2 máximo, WireGuard y tlsmlkem=0
    if nota not in p["por_que_importa"]:
        p["por_que_importa"] = f"{p['por_que_importa']} {nota}".strip()
    p["nota_alto"] = nota
    de_archivo = any(h.get("archivo") for h in g["hallazgos"])
    p["arregla"] = "proveedor" if motivo is not None or not de_archivo else "tu"


def quien_arregla(r: dict) -> dict | None:
    """Rojos «alto» de TLS/grupos separados en «lo arreglas tú» y «lo arregla tu proveedor» (O-076)."""
    lista = list(r.get("problemas") or []) + list(r.get("otros") or []) + list(r.get("proveedor") or [])
    out = {"tu": [], "proveedor": []}
    for p in lista:
        if p.get("arregla") in out and p["titulo"] not in out[p["arregla"]]:
            out[p["arregla"]].append(p["titulo"])
    return out if out["tu"] or out["proveedor"] else None


def quien_arregla_lineas(r: dict) -> list[str]:
    q = r.get("quien_arregla")
    if not q:
        return []
    T = ARREGLA["en" if r.get("idioma") == "en" else "es"]
    out = [T["intro"]]
    for k in ("tu", "proveedor"):
        if q.get(k):
            out.append(f"{T[k]}: " + "; ".join(q[k]) + ".")
    return out


def gravedad_fila(p: dict, r: dict) -> tuple[str, str] | None:
    """(rótulo, texto) de la gravedad de un tema en rojo, o None (O-076)."""
    if not p.get("gravedad"):
        return None
    T = ARREGLA["en" if r.get("idioma") == "en" else "es"]
    texto = T["gravedad"][p["gravedad"]]
    if p.get("arregla"):
        texto += f" — {T['etiqueta'][p['arregla']]}"
    return T["gravedad_rotulo"], texto


def quien_arregla_titulo(r: dict) -> str:
    return ARREGLA["en" if r.get("idioma") == "en" else "es"]["titulo"]


def _problema(g: dict, motivo: str | None = None, idioma: str = "es", plan: dict | None = None) -> dict:
    en = idioma == "en"
    cat = (_en.CATALOGO.get(g["familia"], _en.GENERICO) if en else _CATALOGO.get(g["familia"], _GENERICO))
    generico = cat is (_en.GENERICO if en else _GENERICO)
    if generico:   # familia sin ficha propia: título con su nombre amable
        cat = dict(cat, titulo=_tx.nombre_familia(g["familia"], idioma))
    hs = g["hallazgos"]
    n = len(hs)
    primero = hs[0]
    datos = {"n": n, "lugares": _lugares(n, idioma),
             "explicacion": primero.get("explicacion_en" if en else "explicacion_es") or primero.get("explicacion_es", ""),
             "arreglo": primero.get("arreglo_en" if en else "arreglo_es") or primero.get("arreglo_es", "")}
    if generico:    # sin texto propio de la familia: el de la ficha de la regla en palabras sencillas (R20.10), no el técnico
        from .fichas_dueno import para_hallazgo
        ficha = para_hallazgo(str(primero.get("regla") or ""), g["nivel"], idioma)
        if ficha:
            datos["explicacion"] = ficha["texto"]
            datos["arreglo"] = _arreglo_generico(ficha["quien"], en)
            cat = dict(cat, quien=ficha["quien"])
    por_sitio: dict[str, int] = {}
    for h in hs:
        sitio = h.get("archivo") or h.get("objetivo") or ""
        if sitio:
            por_sitio[sitio] = por_sitio.get(sitio, 0) + 1
    donde = []
    for sitio, c in por_sitio.items():
        if c == 1:
            lin = next((h.get("linea") for h in hs if (h.get("archivo") or h.get("objetivo")) == sitio), None)
            donde.append(f"{sitio}:{lin}" if lin else sitio)
        else:
            donde.append(f"{sitio} ({_en.ROTULOS['lineas'].format(c=c)})" if en else f"{sitio} ({c} líneas)")
    quien, dif = cat["quien"], cat["dificultad"]
    suave = (lambda t: t) if en else _suave
    p = {
        "regla": primero.get("regla"),
        "nivel": g["nivel"],
        "titulo": suave(cat["titulo"].format(**datos)) + (
            (_en.ROTULOS["depende_prov"] if en else " (depende de un proveedor)") if motivo is not None else ""),
        "que_pasa": suave(cat["que_pasa"].format(**datos)),
        "por_que_importa": suave(cat["importa"].format(**datos)),
        "que_hacer": suave(cat["hacer"].format(**datos)),
        "quien": quien,
        "dificultad": dif,
        "cantidad": n,
        "donde": donde[:MAX_DONDE],
        "donde_mas": max(0, len(donde) - MAX_DONDE),
        "depende_proveedor": motivo is not None,
    }
    _gravedad_y_arregla(p, g, motivo, idioma)
    if motivo is not None:
        p["motivo"] = nota_en(g.get("clave"), motivo, plan) if en else sin_promesas(motivo)
        p["quien"] = _en.ROTULOS["ext"] if en else "Un proveedor externo"
        p["dificultad"] = "hard" if en else "difícil"
        p["que_hacer"] = _en.HACER_PROVEEDOR if en else ("Nada por ahora de su lado: pedirle al proveedor su fecha y plan para pasar a la "
                          "protección nueva (o, si es una entidad como el SAT, estar al pendiente de sus anuncios "
                          "oficiales) y anotar la respuesta. Cuando él cambie, se actualiza aquí.")
    return p


def _frase(sem: str, top: list[dict], total_problemas: int, prov: list[dict], idioma: str = "es", lugares: int = 0) -> str:
    if idioma == "en":
        return _en.frase(sem, total_problemas, bool(prov), lugares)
    extra = ""
    if prov:
        extra = " Además hay un tema que depende de un proveedor y se explica abajo."
    if sem == "verde":
        return "Su negocio está bien por ahora: no encontramos protección antigua que requiera atención." + extra
    if sem == "amarillo":
        return ("Su negocio está en amarillo: nada urgente, pero hay cosas que conviene planear "
                f"({_problemas(total_problemas, lugares)} en total).") + extra
    return ("Su negocio está en rojo: hay protección antigua que una computadora cuántica podría romper. "
            f"No es una emergencia de hoy; son {_problemas(total_problemas, lugares)} y le mostramos los 3 más importantes.") + extra


def _problemas(n: int, lugares: int = 0) -> str:
    """«10 temas (13 lugares en el código)»: la misma unidad en todos los documentos."""
    t = "1 tema" if n == 1 else f"{n} temas"
    return f"{t} ({_lugares(lugares)} en el código)" if lugares else t


def revisado(t: dict, idioma: str = "es") -> str:
    """Frase de conteo común al reporte del dueño y al resumen de la junta (temas y lugares, sin contradicciones)."""
    if idioma == "en":
        return _en.revisado(t)
    return (f"Se revisaron {_problemas(t['problemas'], t['hallazgos'])}. Los lugares, por nivel: "
            f"{t['rojo']} en rojo, {t['amarillo']} en amarillo, {t['verde']} en verde.")


MESES = _tx.MESES["es"]


def mes_anio(fecha, idioma: str = "es") -> str:
    """'2027-06-11' -> 'junio 2027' (o 'June 2027')."""
    f = _dt.date.fromisoformat(str(fecha)[:10])
    return f"{(_en.MESES if idioma == 'en' else MESES)[f.month - 1]} {f.year}"


def cuando(fecha_objetivo: str, fecha_reporte: str, proveedor: bool = False, idioma: str = "es") -> str:
    """Una línea sencilla de «cuándo», sin palabras técnicas."""
    meta = mes_anio(fecha_objetivo, idioma)
    if idioma == "en":
        return _en.cuando(meta, fecha_objetivo, fecha_reporte, proveedor)
    c = _tx.CUANDO["es"]
    if proveedor:
        return c["proveedor"].format(meta=meta)
    if str(fecha_objetivo)[:10] <= str(fecha_reporte)[:10]:
        return c["ahora"]
    return c["antes"].format(meta=meta)


def _poner_cuando(problemas: list[dict], an: dict, idioma: str = "es") -> None:
    """Agrega a cada problema su fecha objetivo, tomada de la hoja de ruta (plan.analizar)."""
    fechas = {e["id"]: e["target_date"] for e in an["etapas"]}
    rep = an["plan"]["report_date"]
    for p in problemas:
        filas = [g for g in an["filas"] if g["rule"] == p["regla"] and (g["vendor_key"] is not None) == p["depende_proveedor"]]
        if not filas:
            continue
        g = min(filas, key=lambda g: fechas.get(g["stage"], "9999"))
        p["etapa"] = g["stage"]
        p["fecha_objetivo"] = str(fechas[g["stage"]])[:10]
        p["cuando"] = cuando(p["fecha_objetivo"], rep, p["depende_proveedor"], idioma)


def _cambios(historial: list[dict] | None) -> dict | None:
    if not historial:
        return None
    from ..historial import regreso
    return regreso.cambios(historial)


def _arreglable(h: dict) -> bool:
    """¿Tiene arreglo guiado de Tepantli? (mismo criterio de `arreglar pendientes`; sin leer archivos)."""
    from ..migracion import pendientes
    return pendientes.es_arreglable(str(h.get("regla") or ""), str(h.get("archivo") or ""))


def _estimacion(resultados: list[dict], excepciones: dict, historial: list[dict] | None) -> dict | None:
    """Tiempo estimado (#19): necesita historial del mismo objetivo; sin él la sección no aparece."""
    if not historial:
        return None
    from . import estimacion
    objetivos = {(r.get("tipo"), r.get("objetivo")) for r in resultados}
    serie = [e for e in historial if (e.get("tipo"), e.get("objetivo")) in objetivos]
    vistos = {(e.get("tipo"), e.get("objetivo"), e.get("fecha")) for e in serie}
    serie += [r for r in resultados if (r.get("tipo"), r.get("objetivo"), r.get("fecha")) not in vistos]  # el actual cuenta
    return estimacion.calcular(serie, excepciones) if len(serie) >= 1 else None


def resumen_dueno(resultados: list[dict], excepciones: dict | None = None, plan: dict | None = None,
                  idioma: str = "es", max_problemas: int = MAX_PROBLEMAS, historial: list[dict] | None = None,
                  tareas: dict | None = None) -> dict:
    """Devuelve el resumen para el dueño (`max_problemas`: cuántos van arriba, con su "cuándo"). `excepciones` = {regla_o_archivo: "motivo"}.

    `plan`: el plan.json (opcional) con fechas objetivo; sin él se usan las de plan.py.
    `idioma`: "es" o "en". Mismo contenido y mismas fechas en los dos.
    `tareas` (opcional): resultado de `tareas_avance.calcular` (R22.8); sin él la sección «Avance de tus pendientes» no aparece.
    `historial` (opcional): escaneos guardados; con 2 o más del mismo objetivo se agrega `cambios` (R16.4).
    """
    if idioma not in ("es", "en"):
        raise ValueError("idioma debe ser 'es' o 'en'")
    excepciones = excepciones or {}
    hallazgos = _juntar(resultados)
    hallazgos = [{**h, "nivel": _desc.nivel_minimo(h.get("nivel", "verde"), h)} for h in hallazgos]   # O-065 #16
    n_desc = sum(1 for h in hallazgos if _desc.es_desconocido(h))

    propios: dict[tuple, dict] = {}
    ajenos: dict[tuple, dict] = {}
    for h in hallazgos:
        if h.get("nivel") == "verde":
            continue
        clave_exc = next((k for k in excepciones if _coincide(k, h)), None)
        fam = _familia(h.get("regla", ""))
        if clave_exc is not None:
            motivo = excepciones[clave_exc]
            g = ajenos.setdefault((fam, str(motivo)), {"familia": fam, "nivel": "amarillo", "hallazgos": [],
                                                       "motivo": motivo, "clave": clave_exc})
        else:
            fuera = h.get("contexto", "produccion") != "produccion"
            g = propios.setdefault((fam, fuera),   # un tema por familia: reglas distintas de la misma familia no se repiten
                                   {"familia": fam, "nivel": h["nivel"], "hallazgos": []})
        g["hallazgos"].append(h)
        if NIVELES.index(h["nivel"]) > NIVELES.index(g["nivel"]):
            g["nivel"] = h["nivel"]

    ordenados = sorted(propios.values(), key=_prioridad, reverse=True)
    problemas = [_problema(g, None, idioma, plan) for g in ordenados]
    proveedor = [_problema(g, g["motivo"], idioma, plan) for g in sorted(ajenos.values(), key=_prioridad, reverse=True)]

    sem = "verde"
    for p in problemas:
        if NIVELES.index(p["nivel"]) > NIVELES.index(sem):
            sem = p["nivel"]

    cuenta = {n: 0 for n in NIVELES}
    for h in hallazgos:
        cuenta[h["nivel"]] += 1
    top = problemas[:max_problemas]
    mexico_linea = None
    if idioma == "es":
        from . import mexico
        mexico_linea = mexico.linea_dueno(mexico.seccion(mexico.cargar()))
    _poner_cuando(top, _plan.analizar(resultados, excepciones, plan), idioma)
    fechas = [r.get("fecha") for r in resultados if r.get("fecha")]
    activos = [h for h in hallazgos if h.get("nivel") != "verde"]
    solo_fuera = bool(activos) and all(h.get("contexto", "produccion") != "produccion" for h in activos)
    nota = {"nota_contexto": "solo en pruebas/ejemplos"} if solo_fuera and any(
        h.get("nivel_original") == "rojo" for h in activos) else {}
    from . import desde_inventario
    desde = desde_inventario.calcular(hallazgos)
    extra_desde = {"desde": desde} if desde else {}   # sin esos hallazgos la salida queda igual que antes
    frase = _frase(sem, top, len(problemas), proveedor, idioma, len(hallazgos))
    extra_desc = {}
    if n_desc:
        extra_desc = {"desconocidos": n_desc}
        frase += (f" {n_desc} activo(s) sin clasificar: revíselos a mano; mientras tanto no se muestra «todo verde»."
                  if idioma == "es" else
                  f" {n_desc} unclassified asset(s): review them by hand; until then it is never shown as \"all green\".")
    from . import letra as _letra, vencimientos as _venc
    propios_l, ajenos_l = list(propios.values()), list(ajenos.values())
    letra = _letra.desde_grupos(propios_l, ajenos_l, resultados, _arreglable)
    q_arregla = quien_arregla({"problemas": problemas, "proveedor": proveedor})
    return {
        **({"quien_arregla": q_arregla} if q_arregla else {}),   # O-076: sin rojos «alto» de TLS la salida queda igual
        **nota,
        **extra_desde,
        **extra_desc,
        "letra": letra,
        "vencimientos": _venc.calendario(hallazgos),
        "estimacion": _estimacion(resultados, excepciones, historial),
        "semaforo": sem,
        "frase": frase,
        "problemas": top,
        "otros": problemas[max_problemas:],
        "proveedor": proveedor,
        "totales": {**cuenta, "hallazgos": len(hallazgos), "problemas": len(problemas)},
        "fuentes": [r.get("objetivo", "") for r in resultados if r.get("objetivo")],
        "fecha": max(fechas) if fechas else "",
        "aviso": _en.AVISO if idioma == "en" else AVISO,
        "idioma": idioma,
        "mexico": mexico_linea,
        "cambios": _cambios(historial),
        "tareas": tareas,
    }
