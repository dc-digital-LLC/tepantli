"""Entender preguntas libres en español (tareas 3.2/3.3, agente 6).

Todo es determinista y local: sin modelos de IA y sin internet. La pregunta se
normaliza (minúsculas, sin acentos, abreviaturas de chat, faltas típicas de
ortografía) y se compara contra listas fijas de frases por intención.
"""
from __future__ import annotations

import difflib
import re
import unicodedata

# Intenciones que entiende el asistente.
SEGURO = "seguro"
QUE_HACER = "que_hacer"
RIESGO = "riesgo"
PROVEEDOR = "proveedor"
GLOSARIO = "glosario"
CUANDO = "cuando"
PRECIO = "precio"
SEGUIMIENTO = "seguimiento"
NO_REVISADO = "no_revisado"
NO_ENTENDI = "no_entendi"

# Abreviaturas y modismos de chat -> palabra completa.
ABREVIATURAS = {
    "q": "que", "k": "que", "ke": "que", "qe": "que", "qu": "que",
    "xq": "porque", "pq": "porque", "porq": "porque", "xk": "porque",
    "x": "por", "d": "de", "pa": "para", "pal": "para el", "tb": "tambien", "tmb": "tambien",
    "toy": "estoy", "tamos": "estamos", "ta": "esta", "tas": "estas", "tons": "entonces",
    "ntp": "no te preocupes", "xfa": "por favor", "plis": "por favor", "pls": "por favor",
    "hcer": "hacer", "aser": "hacer", "aci": "asi", "tngo": "tengo", "tnemos": "tenemos",
    "cuantico": "cuantica", "cuanticos": "cuantica", "cuanticas": "cuantica",
    "mlkem": "ml-kem", "kyber": "ml-kem", "mldsa": "ml-dsa", "dilithium": "ml-dsa",
    "slhdsa": "slh-dsa", "sphincs": "slh-dsa", "sha1": "sha-1",
}


def sin_acentos(texto: str) -> str:
    t = unicodedata.normalize("NFD", texto)
    t = "".join(c for c in t if unicodedata.category(c) != "Mn")
    return t


def normalizar(texto: str) -> str:
    """Minúsculas, sin acentos ni signos, abreviaturas expandidas."""
    t = sin_acentos(texto or "").lower()
    t = t.replace("ml kem", "mlkem").replace("ml dsa", "mldsa").replace("slh dsa", "slhdsa")
    t = t.replace("sha 1", "sha1").replace("e.firma", "efirma").replace("e-firma", "efirma")
    t = re.sub(r"[^a-z0-9\- ]+", " ", t)
    palabras = []
    for p in t.split():
        p = p.strip("-")
        if not p:
            continue
        p = re.sub(r"(.)\1{2,}", r"\1", p)  # "seguroooo" -> "seguro"
        palabras.extend(ABREVIATURAS.get(p, p).split())
    return " ".join(palabras)


def clave(palabra: str) -> str:
    """Clave "fonética" para perdonar faltas comunes: b/v, s/z/c, y/ll, h muda, k/qu/c."""
    p = palabra
    p = p.replace("ch", "\x00")
    p = p.replace("h", "")
    p = p.replace("\x00", "ch")
    p = p.replace("ll", "y").replace("v", "b").replace("z", "s").replace("w", "u")
    p = re.sub(r"c([ei])", r"s\1", p)
    p = p.replace("qu", "k").replace("c", "k")
    p = re.sub(r"(.)\1+", r"\1", p)
    return p


def _parecida(a: str, b: str) -> bool:
    if a == b:
        return True
    if min(len(a), len(b)) < 5:
        return False
    return difflib.SequenceMatcher(None, a, b).ratio() >= 0.8


def tokens(texto: str) -> list[str]:
    return [clave(p) for p in normalizar(texto).split()]


def contiene(toks: list[str], frase: str) -> bool:
    """¿Aparece la frase (palabras seguidas, con faltas perdonadas) en los tokens?"""
    f = [clave(p) for p in normalizar(frase).split()]
    if not f:
        return False
    for i in range(len(toks) - len(f) + 1):
        if all(_parecida(toks[i + j], f[j]) for j in range(len(f))):
            return True
    return False


# Frases por intención con su peso. Las frases más largas pesan más para que
# "cuanto tiempo" gane a "cuanto", etc.
FRASES: dict[str, list[tuple[str, float]]] = {
    SEGURO: [
        ("seguro", 3), ("segura", 3), ("seguros", 3), ("seguras", 3), ("seguridad", 1.5),
        ("protegido", 3), ("protegida", 3), ("protegidos", 3), ("a salvo", 3),
        ("estoy bien", 3), ("estamos bien", 3), ("voy bien", 3), ("vamos bien", 3), ("todo bien", 2.5),
        ("como estoy", 2.5), ("como estamos", 2.5), ("como voy", 2.5), ("como vamos", 2.5),
        ("como ando", 2.5), ("como andamos", 2.5), ("que tal estoy", 2.5), ("que onda con", 1.5),
        ("bronca", 2), ("broncas", 2), ("hackear", 2), ("hackean", 2), ("me pueden", 1),
        ("semaforo", 1.5), ("en rojo", 2.5), ("rojo", 1.5), ("en peligro", 2.5), ("aguas", 1.5), ("neta", 0.5),
    ],
    QUE_HACER: [
        ("que hago", 4), ("que hacemos", 4), ("que hacer", 4), ("tengo que hacer", 4.5),
        ("tenemos que hacer", 4.5), ("que debo", 3.5), ("que debemos", 3.5), ("hay que hacer", 4),
        ("por donde empiezo", 5), ("por donde empezamos", 5), ("por donde le", 4), ("empiezo", 3),
        ("empezar", 3), ("primero", 2), ("arreglar", 3), ("arreglo", 2.5), ("arreglamos", 3),
        ("corregir", 3), ("pasos", 2.5), ("plan", 2), ("que sigue", 3.5), ("siguiente paso", 3.5),
        ("prioridad", 2.5), ("prioridades", 2.5), ("cambiar", 2), ("solucion", 2.5),
        ("como le hago", 4), ("como lo arreglo", 4), ("le muevo", 2.5), ("le entro", 2.5),
    ],
    RIESGO: [
        ("riesgo", 4), ("riesgos", 4), ("que tan grave", 4), ("grave", 2.5), ("que tan mal", 4),
        ("que tan malo", 4), ("que tanto", 2), ("expuesto", 3), ("expuesta", 3), ("peligroso", 3),
        ("cuantos problemas", 4), ("problemas", 2), ("esta canon", 3.5), ("que tan canon", 4), ("canon", 2), ("esta feo", 3.5),
        ("que tan feo", 4), ("nivel", 1.5), ("cuanto", 1),
    ],
    PROVEEDOR: [
        ("proveedor", 4), ("proveedores", 4), ("que le digo", 3.5), ("que les digo", 3.5),
        ("que le pido", 3.5), ("que les pido", 3.5), ("que le escribo", 4), ("escribirle", 3),
        ("escribirles", 3), ("escribele", 3), ("correo", 2), ("carta", 2.5), ("mensaje", 2), ("mail", 2),
        ("email", 2), ("banco", 3), ("pac", 3.5), ("facturacion", 2.5), ("efirma", 3), ("sat", 2.5),
        ("hosting", 3), ("contador", 2), ("aspel", 3), ("contpaqi", 3), ("erp", 3), ("nube", 1.5),
        ("redactame", 3), ("redacta", 3), ("borrador", 3),
    ],
    CUANDO: [
        ("cuando llega", 5), ("cuando va a llegar", 5), ("cuando llegan", 5), ("cuando sale", 4),
        ("cuando existe", 4), ("cuando habra", 4), ("ya existe", 3), ("ya hay", 2), ("ya llego", 4),
        ("cuanto tiempo", 5), ("cuanto falta", 5), ("que fecha", 4), ("fecha", 2), ("en que ano", 4),
        ("cuando", 2), ("tiempo tengo", 4), ("tiempo tenemos", 4), ("prisa", 3), ("urge", 3),
        ("urgente", 3),
    ],
}

FRASES[SEGUIMIENTO] = [
    ("no me ha contestado", 7), ("no me han contestado", 7), ("no han contestado", 7), ("no ha contestado", 7),
    ("no contestaron", 7), ("no contesto", 6), ("no me han respondido", 7), ("no me ha respondido", 7),
    ("no han respondido", 7), ("no respondieron", 7), ("quien contesto", 6), ("quien ha contestado", 6),
    ("quienes contestaron", 6), ("ya contestaron", 6), ("ya respondieron", 6), ("quien respondio", 6),
    ("que proveedor me falta", 7), ("que proveedores me faltan", 7), ("proveedor me falta", 7),
    ("proveedores me faltan", 7), ("proveedores pendientes", 6), ("proveedor pendiente", 6),
    ("falta por contestar", 7), ("faltan por contestar", 7), ("me falta por contestar", 7),
    ("seguimiento", 4), ("contestado", 3), ("contestaron", 3), ("respondido", 3), ("respondieron", 3),
]

FRASES[PRECIO] = [
    ("cuanto cuesta", 4), ("cuanto cuestan", 4), ("cuanto cobran", 4), ("cuanto cobras", 4),
    ("cuanto me cobran", 4), ("cuanto me van a cobrar", 4), ("cuanto sale", 4), ("cuanto vale", 4),
    ("cuanto valen", 4), ("cuanto me cuesta", 4), ("cuanto me va a costar", 4), ("cuanto se paga", 4),
    ("cuanto tengo que pagar", 4), ("cuanto hay que pagar", 4), ("cuanto pago", 4),
    ("precio", 4), ("precios", 4), ("costo", 4), ("costos", 4), ("tarifa", 4), ("tarifas", 4),
    ("mensualidad", 4), ("suscripcion", 3), ("licencia", 3), ("es gratis", 4), ("gratis", 3),
    ("gratuito", 3), ("tiene costo", 4), ("cobran", 3), ("cobrar", 3), ("pagar", 2.5), ("cotizacion", 4),
]

PREGUNTAS_QUE_ES = ("que es", "que son", "que significa", "que significan", "que quiere decir",
                    "explicame", "explica", "define", "que onda con el", "que rayos es", "que diablos es")

# Glosario: término -> frases que lo nombran.
TERMINOS: dict[str, tuple[str, ...]] = {
    "computadora cuántica": ("computadora cuantica", "computadoras cuantica", "cuantica",
                             "computacion cuantica", "quantum"),
    "postcuántica": ("postcuantica", "post cuantica", "poscuantica", "pqc", "post-cuantica"),
    "RSA": ("rsa",),
    "curvas elípticas": ("curvas elipticas", "curva eliptica", "ecc", "ecdsa", "ecdh", "ed25519", "x25519"),
    "Diffie-Hellman": ("diffie", "hellman", "dh"),
    "DSA": ("dsa",),
    "MD5": ("md5",),
    "SHA-1": ("sha-1",),
    "ML-KEM": ("ml-kem",),
    "ML-DSA": ("ml-dsa",),
    "SLH-DSA": ("slh-dsa",),
    "híbrido": ("hibrido", "hibrida", "x25519mlkem768"),
    "TLS": ("tls", "ssl", "https", "candado"),
    "SSH": ("ssh",),
    "cifrado": ("cifrado", "cifrar", "encriptar", "encriptado", "encriptacion", "criptografia"),
    "firma digital": ("firma digital", "firmas digitales", "firma electronica"),
    "llave": ("llave", "llaves", "clave privada", "clave publica"),
    "NIST": ("nist",),
    "semáforo": ("semaforo",),
    "candado del sitio web": ("certificado", "certificados", "certificado digital", "certificado ssl"),
}

# Temas que el escaneo puede (o no) haber revisado.
TEMAS: dict[str, tuple[str, ...]] = {
    "servidores": ("servidor", "servidores", "pagina web", "sitio web", "sitio", "pagina", "dominio",
                   "https", "tls", "ssl", "candado"),
    "ssh": ("ssh",),
    "llaves de sitio web": ("certificado", "certificados", "cert"),
    "dependencias": ("dependencias", "librerias", "paquetes", "bibliotecas"),
    "codigo": ("codigo", "programa", "sistema", "app", "aplicacion", "software", "repo", "repositorio"),
}

# Cosas que esta herramienta no revisa nunca (no es antivirus ni firewall).
FUERA_DE_ALCANCE = ("wifi", "antivirus", "virus", "phishing", "ransomware", "firewall", "contrasenas",
                    "contrasena", "password", "passwords", "empleados", "camaras", "respaldo", "respaldos")


def terminos_en(texto: str) -> list[str]:
    toks = tokens(texto)
    return [t for t, frases in TERMINOS.items() if any(contiene(toks, f) for f in frases)]


def temas_en(texto: str) -> list[str]:
    toks = tokens(texto)
    return [t for t, frases in TEMAS.items() if any(contiene(toks, f) for f in frases)]


def fuera_de_alcance(texto: str) -> list[str]:
    toks = tokens(texto)
    return [f for f in FUERA_DE_ALCANCE if contiene(toks, f)]


def puntajes(texto: str) -> dict[str, float]:
    toks = tokens(texto)
    salida = {i: 0.0 for i in FRASES}
    for intencion, frases in FRASES.items():
        for frase, peso in frases:
            if contiene(toks, frase):
                salida[intencion] += peso
    terms = terminos_en(texto)
    pide_definicion = any(contiene(toks, f) for f in PREGUNTAS_QUE_ES)
    if terms and pide_definicion:
        salida[GLOSARIO] = 6.0
    elif pide_definicion:
        salida[GLOSARIO] = 2.0  # "¿qué es X?" con X fuera del glosario: lo dice, no inventa
    elif terms and len(toks) <= 3:
        salida[GLOSARIO] = 3.0  # "rsa?", "ml-kem"
    # "¿cuándo llega la computadora cuántica?" -> CUANDO, no glosario ni seguro.
    if salida[CUANDO] and "computadora cuántica" in terms:
        salida[CUANDO] += 3
    return salida


def clasificar(texto: str) -> str:
    """Devuelve la intención de la pregunta (o NO_ENTENDI)."""
    p = puntajes(texto)
    if p.get(PRECIO, 0) >= 3:  # cualquier pregunta de dinero se contesta aparte: no se inventan precios
        return PRECIO
    orden = (CUANDO, GLOSARIO, SEGUIMIENTO, PROVEEDOR, QUE_HACER, RIESGO, SEGURO)
    mejor = max(orden, key=lambda i: (p.get(i, 0), -orden.index(i)))
    if p.get(mejor, 0) >= 1.5:
        return mejor
    if fuera_de_alcance(texto) or temas_en(texto):
        return NO_REVISADO
    return NO_ENTENDI
