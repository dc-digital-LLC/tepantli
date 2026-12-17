"""Textos fijos del asistente: glosario sencillo y respuesta sobre la computadora cuántica.

Reglas de redacción (las revisa test_asistente.py):
- Español sencillo, para un dueño sin tecnicismos.
- Nunca usar palabras que suenen a sello oficial o a promesa legal.
- Sin fechas inventadas sobre la computadora cuántica.
"""
from __future__ import annotations

# término -> (explicación sencilla, familias del escaneo relacionadas)
GLOSARIO: dict[str, tuple[str, tuple[str, ...]]] = {
    "computadora cuántica": (
        "Es un tipo nuevo de computadora que funciona con reglas de la física muy distintas a las de "
        "una compu normal. Cuando exista una lo bastante grande, podrá abrir los candados digitales que "
        "hoy usan casi todas las empresas (como RSA y las curvas elípticas).",
        ("RSA", "ECC", "DH", "DSA")),
    "postcuántica": (
        "Es la criptografía nueva, diseñada para aguantar tanto a las computadoras de hoy como a las "
        "cuánticas del futuro. Los estándares públicos de NIST se llaman ML-KEM, ML-DSA y SLH-DSA.",
        ("PQ",)),
    "RSA": (
        "Es uno de los candados digitales más usados desde hace décadas: sirve para cifrar y para firmar. "
        "Hoy funciona, pero una computadora cuántica grande lo podría abrir. Hay que cambiarlo por ML-KEM "
        "(para cifrar) o ML-DSA (para firmar).",
        ("RSA",)),
    "curvas elípticas": (
        "Es otra familia de candados digitales (ECDSA, ECDH, X25519, Ed25519). Es rápida y muy común, "
        "pero, igual que RSA, una computadora cuántica grande la podría abrir.",
        ("ECC",)),
    "Diffie-Hellman": (
        "Es una forma clásica de que dos computadoras acuerden una llave secreta. Una computadora "
        "cuántica grande la podría romper; su reemplazo es ML-KEM.",
        ("DH",)),
    "DSA": (
        "Es un método viejo de firma digital. Ya casi no se recomienda y tampoco aguanta una computadora "
        "cuántica; su reemplazo es ML-DSA.",
        ("DSA",)),
    "MD5": (
        "Es una forma vieja de sacar la 'huella' de un archivo o dato. Ya está rota hoy, sin necesidad "
        "de computadora cuántica: se pueden fabricar dos datos distintos con la misma huella.",
        ("MD5",)),
    "SHA-1": (
        "Es otra forma vieja de sacar la 'huella' de un dato. También está rota hoy; se cambia por "
        "SHA-256 o SHA-384.",
        ("SHA1",)),
    "ML-KEM": (
        "Es el candado nuevo (estándar de NIST) para que dos computadoras acuerden una llave secreta sin "
        "que nadie la pueda espiar, ni siquiera con una computadora cuántica. Reemplaza a RSA, ECDH y "
        "Diffie-Hellman para cifrar.",
        ("PQ",)),
    "ML-DSA": (
        "Es la firma digital nueva (estándar de NIST) que aguanta computadoras cuánticas. Reemplaza a "
        "RSA y ECDSA para firmar.",
        ("PQ",)),
    "SLH-DSA": (
        "Es otra firma digital nueva (estándar de NIST), más lenta pero muy conservadora. Sirve de "
        "respaldo de ML-DSA.",
        ("PQ",)),
    "híbrido": (
        "Es usar al mismo tiempo el candado viejo y el nuevo (por ejemplo X25519MLKEM768). Así, si uno "
        "fallara, el otro sigue protegiendo. Es la forma recomendada de hacer el cambio.",
        ("PQ",)),
    "TLS": (
        "Es lo que protege la conexión entre el navegador y tu página web (el candadito junto a la "
        "dirección). Hay que configurarlo para que use el intercambio híbrido con ML-KEM.",
        ("TLS",)),
    "SSH": (
        "Es la conexión segura que usan tus programadores para entrar a tus servidores. También tiene "
        "que pasar a algoritmos nuevos (por ejemplo mlkem768x25519).",
        ("SSH",)),
    "cifrado": (
        "Cifrar es revolver la información para que solo quien tiene la llave la pueda leer. La "
        "criptografía es el conjunto de técnicas para cifrar y firmar.",
        ()),
    "firma digital": (
        "Es la forma de comprobar que un documento o mensaje viene de quien dice y que nadie lo cambió. "
        "La e.firma del SAT y las facturas usan firmas digitales.",
        ("RSA", "ECC", "DSA")),
    "llave": (
        "Una llave es un número secreto que abre o cierra el candado digital. Quien tiene la llave "
        "privada puede leer o firmar; por eso nunca debe salir de tus computadoras.",
        ()),
    "NIST": (
        "Es el instituto de estándares del gobierno de Estados Unidos. Publicó los estándares de "
        "criptografía postcuántica que usa todo el mundo: ML-KEM, ML-DSA y SLH-DSA.",
        ()),
    "candado del sitio web": (
        "Es el archivo que demuestra que tu página web es de verdad tuya y que activa el candadito del "
        "navegador. Por dentro lleva una llave (casi siempre RSA o curvas elípticas) que, con el tiempo, "
        "también habrá que cambiar por una postcuántica.",
        ("CERT",)),
    "semáforo": (
        "Es el resumen del escaneo: rojo = hay algo viejo o roto que cambiar; amarillo = no está roto, "
        "pero hay que planear el cambio; verde = lo revisado ya usa algo nuevo o no se encontró nada viejo.",
        ()),
}

CUANDO = (
    "Nadie sabe la fecha exacta en que llegará una computadora cuántica capaz de romper RSA o las curvas "
    "elípticas, y desconfía de quien te dé una fecha segura. Lo que sí se sabe: alguien puede grabar hoy "
    "tu información cifrada y guardarla; cuando esa computadora exista, lo grabado hoy se puede descifrar "
    "después. Por eso conviene empezar el cambio ahora, sobre todo con datos que deben seguir siendo "
    "secretos por muchos años (contratos, datos de clientes, facturas)."
)

SUGERENCIAS = [
    "¿Estoy seguro?",
    "¿Qué tengo que hacer? / ¿Por dónde empiezo?",
    "¿Cuánto riesgo tengo?",
    "¿Qué le digo a mi proveedor?",
    "¿Qué es RSA? / ¿Qué es ML-KEM?",
    "¿Cuándo llega la computadora cuántica?",
]

AVISO = ("Esto es un inventario de lo que revisé, no un sello oficial ni una promesa legal; "
         "solo vale para lo que se escaneó y en la fecha del escaneo.")


# Preguntas de dinero: la herramienta no maneja precios ni los conoce. Sin números ni promesas.
TEXTO_PRECIO = (
    "Eso no lo sé: esta herramienta no maneja precios ni los conoce, así que no te voy a dar ninguna cifra "
    "ni decirte si algo es gratis o de paga, porque sería inventar. Yo solo contesto sobre lo que encontró "
    "tu escaneo. Si necesitas saber costos, pregúntalo directamente a quien te ofrece el servicio."
)
