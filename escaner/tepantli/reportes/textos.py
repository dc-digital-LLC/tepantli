"""Catálogo único de textos ES/EN compartidos por los reportes (R8.13).

Aquí viven, en un solo lugar, los textos que antes estaban repetidos en resumen, técnico, EUA, avance,
guía de proveedores, reglas, México y calendario: el aviso fijo, los meses, los nombres de las etapas S0 a S4,
el método de Mosca, la línea «cuándo» y las palabras que se neutralizan para no sonar a promesa.
Cada módulo importa de aquí (y conserva sus nombres de siempre); ninguno vuelve a escribirlos.
Solo texto y expresiones regulares: este módulo no importa nada del paquete.
"""
from __future__ import annotations

import re

IDIOMAS = ("es", "en")

# --- Aviso fijo ----------------------------------------------------------------------------------------
# Cada reporte lleva su aviso; todos dicen «no es certificación ni garantía de cumplimiento».
AVISO = {
    "resumen": {"es": "Inventario y plan de migración. No es una certificación ni garantía de cumplimiento legal.",
                # Un solo aviso en inglés para toda la app (R12.2): el mismo del reporte de EUA.
                "en": "This is an inventory and migration plan. It is not a certification or a guarantee of "
                      "regulatory compliance until reviewed and signed by a qualified security expert."},
    # Reporte de EUA, reporte técnico y avance en inglés (la app en inglés lo comparte).
    "eua": {"en": "This is an inventory and migration plan. It is not a certification or a guarantee of "
                  "regulatory compliance until reviewed and signed by a qualified security expert."},
    "guia": {"es": "Esta guía es una ayuda para conversar con sus proveedores. No es una certificación ni una garantía "
                   "de cumplimiento legal. Se genera en su computadora y no se envía a nadie.",
             "en": "This guide helps you talk to your vendors. It is not a certification or a guarantee of legal "
                   "compliance. It is generated on your computer and is never sent to anyone."},
}

# --- Fechas y «cuándo» ----------------------------------------------------------------------------------
MESES = {"es": ("enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto", "septiembre", "octubre",
                "noviembre", "diciembre"),
         "en": ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
                "November", "December")}
ROTULO_CUANDO = {"es": "Cuándo", "en": "When"}
CUANDO = {
    "es": {"proveedor": "Cuando su proveedor lo ofrezca; la meta es antes de {meta}", "ahora": "Ahora",
           "antes": "Antes de {meta}"},
    "en": {"proveedor": "When your provider offers it; the target is before {meta}", "ahora": "Now",
           "antes": "Before {meta}"},
}

# --- Sección «Qué cambió desde el último escaneo» (R16.4) ------------------------------------------------------
# La arma historial/regreso.py (reutiliza comparar()); el resumen del dueño y el avance solo la dibujan.
CAMBIOS = {
    "es": {
        "titulo": "Qué cambió desde el último escaneo",
        "entre": "Entre el escaneo del {antes} y el del {ahora}:",
        "regresaron": "Regresaron (ya se habían arreglado y volvieron): {rojo} en rojo y {amarillo} en amarillo.",
        "arreglados": "Se arreglaron: {rojo} en rojo y {amarillo} en amarillo.",
        "nuevos": "Son nuevos: {rojo} en rojo y {amarillo} en amarillo.",
        "sin_cambios": "No hubo cambios en rojo ni en amarillo.",
        "etiqueta": {"regreso": "Regresó", "arreglado": "Se arregló", "nuevo": "Nuevo"},
        "nivel": {"rojo": "rojo", "amarillo": "amarillo"},
        "detalle": "{etiqueta} ({nivel}): {familia}. Regla {regla}, {donde}",
        "sin_linea": "sin línea",
        "mas": "y {n} más",
    },
    "en": {
        "titulo": "What changed since the last scan",
        "entre": "Between the scan of {antes} and the scan of {ahora}:",
        "regresaron": "Came back (had been fixed and returned): {rojo} red and {amarillo} yellow.",
        "arreglados": "Fixed: {rojo} red and {amarillo} yellow.",
        "nuevos": "New: {rojo} red and {amarillo} yellow.",
        "sin_cambios": "There were no changes in red or yellow.",
        "etiqueta": {"regreso": "Came back", "arreglado": "Fixed", "nuevo": "New"},
        "nivel": {"rojo": "red", "amarillo": "yellow"},
        "detalle": "{etiqueta} ({nivel}): {familia}. Rule {regla}, {donde}",
        "sin_linea": "no line",
        "mas": "and {n} more",
    },
}
MAX_CAMBIOS = 5

# --- Sección «Servidores y llaves vistos sin conectarse» (R23.9) -----------------------------------------------
# La arma desde_inventario.py con los hallazgos de `pqc-scan red --desde`; solo cuenta, nunca muestra llaves ni código.
DESDE = {
    "es": {
        "titulo": "Servidores y llaves vistos sin conectarse",
        "servidores": "Vimos {n} en los archivos que ya tienes (lista de servidores conocidos y configuración de acceso), sin conectarnos a ninguno.",
        "viejas": "{n} usan una llave de tipo viejo, que una computadora cuántica podría falsificar en el futuro.",
        "sin_viejas": "Ninguno usa una llave de tipo viejo.",
        "ajustes": "Además, {n} en tu configuración de acceso remoto usan algo antiguo.",
        "hacer": "Qué hacer: pide a quien administra esos servidores que estrene llaves de tipo nuevo, y cuando lo hagan actualiza tus archivos. Para ver el detalle de cada servidor, revisa el reporte técnico.",
        "nada": "Qué hacer: nada por ahora.",
        "servidor": ("1 servidor", "{n} servidores"),
    },
    "en": {
        "titulo": "Servers and keys found without connecting",
        "servidores": "We saw {n} in the files you already have (known servers list and access settings), without connecting to any of them.",
        "viejas": "{n} use an old-style key, which a quantum computer could forge in the future.",
        "sin_viejas": "None of them use an old-style key.",
        "ajustes": "Also, {n} in your remote access settings use something outdated.",
        "hacer": "What to do: ask whoever runs those servers to switch to new-style keys, and update your files when they do. For the detail of each server, see the technical report.",
        "nada": "What to do: nothing for now.",
        "servidor": ("1 server", "{n} servers"),
    },
}

# --- Etapas S0 a S4 de la hoja de ruta (nombre, descripción) -----------------------------------------------
ETAPAS = {
    "en": {
        "S0": ("Inventory and governance",
               "Keep this inventory and CBOM current; rescan on every change (CI)."),
        "S1": ("Public-facing key exchange and quick wins",
               "Internet-facing TLS/SSH and low-effort fixes first (harvest-now, decrypt-later)."),
        "S2": ("Application cryptography (encryption, signatures, tokens)",
               "Replace legacy algorithms in application code behind a single crypto-agile layer."),
        "S3": ("Vendor-dependent items",
               "Request each vendor's PQ roadmap and dates; migrate when they offer it."),
        "S4": ("Verification and continuous monitoring",
               "Verify negotiated algorithms in production and block regressions in CI."),
    },
    "es": {
        "S0": ("Inventario y orden",
               "Mantener este inventario al día y volver a escanear en cada cambio (en GitHub Actions)."),
        "S1": ("Lo que ve el público y arreglos rápidos",
               "Primero las conexiones de internet (TLS, SSH) y los cambios fáciles, porque alguien puede "
               "grabar hoy el tráfico para abrirlo después."),
        "S2": ("Criptografía de las aplicaciones (cifrado, firmas, sesiones)",
               "Cambiar los algoritmos viejos del código, dejándolos en un solo lugar para poder cambiarlos otra vez."),
        "S3": ("Temas que dependen de proveedores",
               "Pedir a cada proveedor su plan y su fecha; cambiar cuando él lo ofrezca."),
        "S4": ("Verificación y vigilancia continua",
               "Comprobar en producción qué algoritmos se usan y bloquear en CI que regrese lo viejo."),
    },
}
ESTADO_ETAPA_EN = {"S0": "In progress: inventory produced by this report", "S4": "Ongoing",
                   "abierta": "Open", "sin_pendientes": "No open findings"}

# --- Método de la matriz de riesgo (Mosca) -----------------------------------------------------------------
FORMULA_EN = ("score = sensitivity (1-3) x criticality (1-3) x Mosca factor (1-3); difficulty "
              "is reported separately and drives stage assignment")
MOSCA_EN = ("Mosca inequality: if X (years data must stay protected) + Y (years to migrate) >= Z "
            "(years until a cryptographically relevant quantum computer, planning assumption), "
            "the data is exposed. Factor 3 if X+Y >= Z, 2 if within 3 years, 1 otherwise or if X = 0.")
NOTA_METODO_EN = "All values are editable defaults in plan.json; they are planning assumptions, not predictions."
FORMULA_ES = ("**Cómo se calcula.** Puntos = sensibilidad (1 a 3) × criticidad (1 a 3) × factor de Mosca (1 a 3). "
              "La dificultad no multiplica: decide cuántos años tarda el cambio y a qué etapa va.")
MOSCA_ES = ("**Cuenta de Mosca.** X = años que el dato debe seguir secreto; Y = años que tarda migrar; "
            "Z = años hasta una computadora cuántica útil (supuesto de planeación: año {anio}, "
            "o sea {z} años desde el reporte; no es una predicción). Si X + Y ≥ Z el factor es 3; si faltan "
            "3 años o menos, 2; en otro caso, 1 (y 1 si X = 0). Y por dificultad: fácil {facil}, "
            "mediana {mediana}, difícil {dificil} años. "
            "Nivel: Alto desde {alto} puntos, Medio desde {medio}. "
            "Todos estos valores se pueden cambiar en `plan.json`.")

# --- Palabras que no se usan como promesa ---------------------------------------------------------------------
# Neutralizar texto ajeno en español (en este orden) y en inglés; y detectar lo que quede (fuera del aviso fijo).
REEMPLAZOS = {
    "es": [
        (r"(?i)\bcertificados\b", "credenciales digitales"),
        (r"(?i)\bcertificado\b", "credencial digital"),
        (r"(?i)\bcumplimiento\b", "requisitos"),
        (r"(?i)\bcumplen\b", "están alineados"),
        (r"(?i)\bcumple\b", "está alineado"),
        (r"(?i)\bgarant[ií]a\b", "seguridad"),
        (r"(?i)\bgarantiza\w*", "asegura"),
        (r"(?i)\bcertificad([oa])s?\b", r"validad\1"),
        (r"(?i)\bgarantizad([oa])s?\b", r"asegurad\1"),
        (r"(?i)\bcertificar\b", "validar"),
        (r"(?i)\bcertificaci[oó]n\b", "validación"),
    ],
    "en": [
        (r"(?i)\bnon-?compliant\b", "not aligned"),
        (r"(?i)\bcompliant\b", "aligned"),
        (r"(?i)\bcompliance\b", "requirements"),
        (r"(?i)\bcertified\b", "validated"),
        (r"(?i)\bcertification\b", "validation"),
        (r"(?i)\bcertif(y|ies)\b", "validate"),
        (r"(?i)\bguarantee[sd]?\b", "assurance"),
    ],
}
# «arreglar certificado» es el nombre real del subcomando, no una promesa.
PROHIBIDAS_ES = r"(?<!arreglar )\b(certificad[oa]s?|certificaci[oó]n|certificar|cumple[n]?|cumplimiento|garantiza\w*|garant[ií]a|garantizad[oa]s?)\b"
PROHIBIDAS_EN = (r"\b(compliant|compliance|certified|certification|certify|certifies|"
                 r"guarantee|guaranteed|guarantees)\b")
_COMPILADOS: dict[str, list] = {}


# --- Nombre amable de cada familia de regla (PQC-<FAMILIA>-NNN), en español y en inglés ----------
# Única fuente de nombres: la usan el resumen del dueño, el avance, el reporte técnico, el de EUA y el panel.
# La prueba `test_familias.py` falla si una familia de REGLAS.md no está aquí o trae frases de promesa.
NOMBRE_FAMILIA: dict[str, tuple[str, str]] = {
    "AGIL": ("Costaría cambiar de método: está fijo en el código o llega por una variable", "Switching methods would be hard: it is hard-wired in the code or comes from a variable"),
    "MALUSO": ("Cifrado mal usado en el código (IV o nonce fijo, sal fija, llave escrita en el código)",
               "Encryption misused in code (fixed IV or nonce, fixed salt, key written in the code)"),
    "IMP": ("Resultado importado de otra herramienta (CBOM, testssl.sh, sslyze, ssh-audit)", "Result imported from another tool (CBOM, testssl.sh, sslyze, ssh-audit)"),
    "RSA": ("RSA (cifrado y firmas)", "RSA (encryption / signatures)"),
    "ECC": ("Curvas elípticas (ECDSA / ECDH)", "Elliptic-curve cryptography (ECDSA / ECDH)"),
    "DH": ("Intercambio de llaves Diffie-Hellman", "Diffie-Hellman key exchange"),
    "DSA": ("Firmas DSA", "DSA signatures"),
    "JWT": ("Firma de sesiones (JWT) con RSA o curvas", "Token signing (JWT) with RSA/ECC"),
    "JWTC": ("Firma de sesiones (JWT) en la configuración de la app", "Token signing (JWT) in app configuration"),
    "DNSSEC": ("DNSSEC en archivos (zonas, BIND, llaves de dnssec-keygen)", "DNSSEC in files (zones, BIND, dnssec-keygen keys)"),
    "PGP": ("Llaves OpenPGP (.asc, .gpg, .pgp)", "OpenPGP keys (.asc, .gpg, .pgp)"),
    "PKI": ("PKI de la empresa (Vault, cert-manager, step-ca)", "Company PKI (Vault, cert-manager, step-ca)"),
    "CAC": ("Credenciales y CA administradas en la nube (AWS, Google, Azure)", "Credentials and managed CAs in the cloud (AWS, Google, Azure)"),
    "SCH": ("Windows y IIS (Schannel, .reg, PowerShell)", "Windows and IIS (Schannel, .reg, PowerShell)"),
    "KMS": ("Llaves en los servicios de llaves de la nube (KMS, Key Vault)", "Keys in cloud key services (KMS, Key Vault)"),
    "AZ": ("Azure en Bicep y plantillas ARM (Application Gateway, política de llaves de Key Vault)", "Azure in Bicep and ARM templates (Application Gateway, Key Vault key policy)"),
    "K8S": ("Kubernetes (kubeconfig)", "Kubernetes (kubeconfig)"),
    "SSH": ("Llaves e intercambio de SSH", "SSH host/user keys and key exchange"),
    "TLS": ("TLS sin intercambio postcuántico", "TLS configuration without PQ key exchange"),
    "POL": ("Plazos y mínimos de tu política", "Deadlines and minimums of your policy"),
    "PERFIL": ("Servidor TLS contra el perfil moderno o intermedio", "TLS server against the modern or intermediate profile"),
    "NUBE": ("Política TLS del balanceador en la nube sin ML-KEM", "Cloud load balancer TLS policy without ML-KEM"),
    "CLOUD": ("Política de seguridad de la nube", "Cloud security policy"),
    "CERT": ("Credencial digital X.509 (llave vieja o por vencer)", "X.509 certificate (legacy key or near expiry)"),
    "ALM": ("Almacenes de llaves y credenciales digitales", "Key and certificate stores"),
    "OSSL": ("Llaves RSA creadas por scripts (OpenSSL)", "RSA keys generated by scripts (OpenSSL)"),
    "SCR": ("Scripts que crean llaves o usan protocolos viejos", "Scripts that create keys or use old protocols"),
    "PEM": ("Material de llaves PEM (algoritmo no visible)", "PEM key material (algorithm not visible)"),
    "MD5": ("Huella MD5 (rota hoy)", "MD5 hash (classically broken)"),
    "SHA1": ("Huella SHA-1 (rota hoy)", "SHA-1 hash (classically broken)"),
    "DEP": ("Librería de terceros con criptografía vieja", "Third-party library with legacy cryptography"),
    "PQ": ("Uso postcuántico incompleto", "Incomplete post-quantum usage"),
    "ALERTA": ("Alerta nueva del escaneo", "New scan alert"),
    "EXC": ("Excepción aprobada que vence", "Approved exception that is expiring"),
    "INFO": ("Avisos del escaneo (no cambian el semáforo)", "Scan notices (do not change the traffic light)"),
    "MALLA": ("Programas que hablan entre sí (malla de servicios y proxys)", "Service mesh and proxies"),
    "VPN": ("VPN (strongSwan, OpenVPN, WireGuard)", "VPN (strongSwan, OpenVPN, WireGuard)"),
    "IAC": ("Configuración de servidores (programas como nginx, Apache, Kubernetes, Terraform...)",
            "Server and infrastructure configuration (programs such as nginx, Apache, Kubernetes, Terraform...)"),
    "MOV": ("Apps móviles y contenedores (Android, iOS, Docker, Helm)", "Mobile apps and containers (Android, iOS, Docker, Helm)"),
    "SVC": ("Servicios: correo, bases de datos, Redis y Java", "Services: mail, databases, Redis and Java"),
    "JCA": ("Clases de Java (JCA) para RSA, curvas elípticas y DH", "Java (JCA) classes for RSA, elliptic curves and DH"),
    "CORREO": ("Correo electrónico del dominio", "Domain email"),
    "WEB": ("Cabeceras de seguridad del sitio web", "Website security headers"),
    "DNS": ("Seguridad del dominio (DNSSEC)", "Domain security (DNSSEC)"),
    "CAP": ("Captura de red propia (incluye QUIC / HTTP/3)", "Your own network capture (includes QUIC / HTTP/3)"),
    "RED": ("Conexión a servidores durante el escaneo", "Connecting to servers during the scan"),
    "HIST": ("Retrocesos frente al escaneo anterior", "Setbacks compared with the previous scan"),
    "PROV": ("Proveedores externos", "External providers"),
    "C": ("Código en C y C++", "C and C++ code"),
    "CS": ("Código en C# (.NET)", "C# (.NET) code"),
    "KT": ("Código en Kotlin", "Kotlin code"),
    "RB": ("Código en Ruby", "Ruby code"),
    "RS": ("Código en Rust", "Rust code"),
    "SW": ("Código en Swift", "Swift code"),
    "AND": ("Código de Android en Java", "Android code in Java"),
    "DART": ("Código en Dart y Flutter", "Dart and Flutter code"),
    "PHP": ("Código en PHP", "PHP code"),
    "WIN": ("Cifrado de Windows (CryptoAPI / CNG) en VB, Delphi y C", "Windows crypto (CryptoAPI / CNG) in VB, Delphi and C"),
    "PAS": ("Código en Delphi (Object Pascal)", "Delphi (Object Pascal) code"),
    "PL": ("Código en Perl", "Perl code"),
    "LUA": ("Código en Lua", "Lua code"),
    "ERL": ("Código en Erlang y Elixir", "Erlang and Elixir code"),
    "JVM": ("Código en Scala, Groovy y Clojure", "Scala, Groovy and Clojure code"),
    "SIM": ("Cifrado simétrico viejo (DES, 3DES, RC4, RC2, IDEA, CAST5, RC5, Blowfish, modo ECB)",
            "Legacy symmetric encryption (DES, 3DES, RC4, RC2, IDEA, CAST5, RC5, Blowfish, ECB mode)"),
    "MD4": ("Huella MD2 o MD4 (rota hoy)", "MD2 or MD4 hash (classically broken)"),
    "HMAC": ("Firma con llave secreta (HMAC) apoyada en SHA-1 o MD5", "Secret-key signature (HMAC) built on SHA-1 or MD5"),
}


def nombre_familia(fam: str, idioma: str = "es") -> str:
    """Nombre amable de la familia; si no se conoce, un texto genérico (nunca el código crudo)."""
    n = NOMBRE_FAMILIA.get(fam)
    if n is None:
        return "Protección antigua" if idioma == "es" else "Old protection"
    return n[0] if idioma == "es" else n[1]


def neutralizar(texto, idioma: str = "es", solo: int | None = None) -> str:
    """Quita del texto ajeno las palabras que suenan a promesa (`solo`: usa solo los primeros N reemplazos)."""
    if idioma not in _COMPILADOS:
        _COMPILADOS[idioma] = [(re.compile(p), r) for p, r in REEMPLAZOS[idioma]]
    t = "" if texto is None else str(texto)
    for rx, nuevo in _COMPILADOS[idioma][:solo]:
        t = rx.sub(nuevo, t)
    return t


def suave(texto) -> str:
    """Solo «certificado» -> «credencial digital» (los dos primeros reemplazos en español)."""
    return neutralizar(texto, "es", solo=2)


# --- México ---------------------------------------------------------------------------------------------------
MEXICO = {
    "titulo": "México: lo que dicen las autoridades",
    "titulo_dueno": "Lo que dicen las autoridades en México",
    "sin_obligacion": ("No encontramos ninguna obligación pública en México de pasar a criptografía postcuántica. "
                       "Los temas del SAT y de los bancos dependen de lo que ofrezcan sus proveedores."),
}

# --- Hoja de ruta exportable (CSV y .ics) ---------------------------------------------------------------------
CALENDARIO = {
    "es": {"etapa": "Etapa", "problema": "Problema", "pendientes": "{n} pendiente(s) hoy", "resp": "Responsable",
           "nombre_cal": "Hoja de ruta postcuántica", "aviso": "aviso",
           "cols": ("tipo", "id", "nombre", "fecha", "responsable", "pendientes", "descripcion")},
    "en": {"etapa": "Stage", "problema": "Problem", "pendientes": "{n} open today", "resp": "Owner",
           "nombre_cal": "Post-quantum roadmap", "aviso": "notice",
           "cols": ("type", "id", "name", "date", "owner", "open", "description")},
}


# --- Sección «Por tipo de hallazgo» del reporte técnico (R18.5) -----------------------------------------------
FAMILIAS = {
    "es": {"titulo": "Por tipo de hallazgo",
           "intro": ("Una subsección por tipo de problema (familia), solo con lo que está en producción: cuántos hay en rojo, "
                     "en amarillo y en verde, los archivos con más pendientes (ruta y línea; nunca código) y cómo arreglarlo. "
                     "Los números son los mismos del inventario del panel."),
           "conteo": "Producción: {rojo} en rojo, {amarillo} en amarillo, {verde} en verde.",
           "archivos": "Archivos con más pendientes:", "hallazgos": "{n} hallazgo(s)", "linea": "línea {n}",
           "arreglo": "Arreglo sugerido:", "comando": "Comando:", "sin_arreglo": "Revise el detalle con el equipo técnico.",
           "vacio": "No hay hallazgos de producción por tipo."},
    "en": {"titulo": "By finding type",
           "intro": ("One subsection per type of problem (family), production only: how many are red, yellow and green, "
                     "the files with the most open items (path and line; never code) and how to fix it. "
                     "The numbers are the same as the panel inventory."),
           "conteo": "Production: {rojo} red, {amarillo} yellow, {verde} green.",
           "archivos": "Files with the most open items:", "hallazgos": "{n} finding(s)", "linea": "line {n}",
           "arreglo": "Suggested fix:", "comando": "Command:", "sin_arreglo": "Review the details with the technical team.",
           "vacio": "There are no production findings by type."},
}
# Comando de `pqc-scan arreglar` por familia ({a} = archivo del primer hallazgo; {al} = archivo:línea). Sin comando = no hay.
COMANDO_FAMILIA = {
    "TLS": "pqc-scan arreglar tls {a} --copia ./prueba", "CLOUD": "pqc-scan arreglar tls {a} --copia ./prueba", "NUBE": "pqc-scan arreglar tls {a} --copia ./prueba",
    "IAC": "pqc-scan arreglar tls {a} --copia ./prueba", "SSH": "pqc-scan arreglar ssh {a} --copia ./prueba",
    "SVC": "pqc-scan arreglar servicios {a} --copia ./prueba", "CERT": "pqc-scan arreglar certificado {a}",
    "PEM": "pqc-scan arreglar certificado {a}", "ALM": "pqc-scan arreglar certificado {a}",
}


# --- Respuestas para el cuestionario de seguridad (R21.6) ------------------------------------------------------------
# Preguntas genéricas (redactadas aquí, sin copiar ningún cuestionario) y las frases de cada respuesta.
# Claves de frase: si, no, parcial, nose. Campos: {n} cuántos, {de} cuántos en total, {ambito} qué se escaneó, {lista} nombres.
# Regla fija: lo que el escaneo no puede saber se contesta «No lo sabemos con este escaneo» y se dice qué revisar.
CUESTIONARIO = {
    "es": {
        "titulo": "Respuestas para el cuestionario de seguridad",
        "subtitulo": "Preparadas con los datos de su escaneo. Revíselas con su equipo antes de enviarlas a quien se las pidió.",
        "uso": ("Qué es esto: respuestas cortas a preguntas comunes de clientes, aseguradoras y auditores sobre cifrado. "
                "Cada una sale solo de lo que encontró el escaneo y cita de dónde (reglas del escáner y lugares). "
                "Si el escaneo no tiene datos para una pregunta, dice «No lo sabemos con este escaneo» y qué revisar. "
                "Es un inventario y un plan, no un dictamen de nadie: lo que usted responda a otra persona es decisión y responsabilidad suya."),
        "escaneado": "Escaneos usados",
        "sin_escaneos": "No hay escaneos: todas las respuestas son «No lo sabemos con este escaneo».",
        "ambitos": {"codigo": "código", "red": "servidores y red", "sbom": "lista de componentes (SBOM)", "proveedores": "proveedores"},
        "conteo": "Resumen: {si} Sí · {no} No · {parcial} Parcial · {nose} No lo sabemos",
        "respuesta": "Respuesta", "fuente": "De dónde sale", "revisar": "Qué revisar",
        "sin_fuente": "ninguna (sin datos del escaneo)", "donde": "lugares",
        "resp": {"si": "Sí", "no": "No", "parcial": "Parcial", "nose": "No lo sabemos"},
        "nose": "No lo sabemos con este escaneo.",
        "escaneo_de": "escaneo de {ambito} ({fecha})",
        "q": {
            "inventario": {
                "pregunta": "¿Tienen un inventario de la criptografía que usan (qué algoritmos, dónde y qué tan viejos)?",
                "si": "Sí: el escaneo cubre {ambito} y encontró {n} puntos con criptografía (rojo, amarillo o verde).",
                "parcial": "Parcial: el inventario cubre solo {ambito}; falta revisar {falta}.",
                "no": "No: el escaneo se hizo ({ambito}) pero no encontró ninguna criptografía que listar.",
                "revisar": "Escanee su código y también sus servidores (`pqc-scan codigo` y `pqc-scan red`) y guarde cada resultado."},
            "tls": {
                "pregunta": "¿Usan TLS 1.2 o superior en todos sus servidores y rechazan las versiones viejas (SSL, TLS 1.0 y 1.1)?",
                "si": "Sí: en los {de} servidores revisados se comprobó que rechazan TLS 1.0 y 1.1.",
                "no": "No: {n} de {de} servidores revisados aceptan versiones viejas o no usan TLS.",
                "parcial": "Parcial: {n} de {de} servidores aceptan versiones viejas o no usan TLS, o falta comprobar que las rechacen ({falta} sin comprobar).",
                "nose": "No lo sabemos con este escaneo: no se revisó ningún servidor.",
                "revisar": "Escanee sus servidores públicos e internos con `pqc-scan red HOST:PUERTO`."},
            "rsa_corta": {
                "pregunta": "¿Hay llaves RSA de menos de 2048 bits?",
                "si": "Sí: se detectaron {n} lugares con RSA de menos de 2048 bits.",
                "no": "No: no se detectó ninguna en lo escaneado ({ambito}).",
                "no_ejemplos": "No: en producción no hay; solo aparece en pruebas o ejemplos ({n} lugares).",
                "revisar": "Escanee el código y los servidores; revise también llaves guardadas fuera de lo escaneado (equipos, proveedores)."},
            "hash": {
                "pregunta": "¿Usan SHA-1 o MD5 en funciones de seguridad (firmas, contraseñas, credenciales digitales)?",
                "si": "Sí: se detectaron {n} lugares con SHA-1 o MD5; el escáner no distingue si cada uno es para seguridad o para otra cosa, hay que revisarlos.",
                "no": "No: no se detectó SHA-1 ni MD5 en lo escaneado ({ambito}).",
                "no_ejemplos": "No: en producción no hay; solo aparece en pruebas o ejemplos ({n} lugares).",
                "revisar": "Escanee el código y los servidores; revise sistemas de terceros que no se escanearon."},
            "roto": {
                "pregunta": "¿Hay cifrados rotos o muy débiles (DES, 3DES, RC4, RC2)?",
                "si": "Sí: se detectaron {n} lugares con cifrados débiles ({lista}).",
                "no": "No: no se detectaron en el código escaneado.",
                "no_ejemplos": "No: en producción no hay; solo aparecen en pruebas o ejemplos ({n} lugares).",
                "revisar": "Escanee el código de la empresa; este escáner revisa estos cifrados en el código, no en equipos ni en sistemas de terceros."},
            "cuantica": {
                "pregunta": "¿Usan criptografía que una computadora cuántica podría romper (RSA, curvas elípticas, Diffie-Hellman, DSA)?",
                "si": "Sí: se detectaron {n} lugares con criptografía que no es postcuántica ({lista}). Es lo normal hoy; por eso hay un plan de cambio.",
                "no": "No: no se detectó en lo escaneado ({ambito}).",
                "no_ejemplos": "No: en producción no hay; solo aparece en pruebas o ejemplos ({n} lugares).",
                "revisar": "Escanee el código y los servidores."},
            "hibrido": {
                "pregunta": "¿Sus conexiones públicas ya usan intercambio de llaves postcuántico híbrido (ML-KEM)?",
                "si": "Sí: los {de} servidores revisados ya ofrecen intercambio postcuántico híbrido.",
                "no": "No: ninguno de los {de} servidores revisados lo ofrece (o no se pudo comprobar).",
                "parcial": "Parcial: {n} de {de} servidores revisados ya lo ofrecen.",
                "nose": "No lo sabemos con este escaneo: no se revisó ningún servidor.",
                "revisar": "Escanee sus servidores con `pqc-scan red HOST:PUERTO` y pregunte a su proveedor de nube o CDN."},
            "plan": {
                "pregunta": "¿Tienen un plan de migración a criptografía postcuántica, con fechas?",
                "si": "Sí: hay un plan por etapas (S0 a S4) con fecha objetivo de cada una, tomado del archivo de plan que usted entregó.",
                "parcial": "Parcial: este reporte propone un plan por etapas (S0 a S4) con fechas sugeridas; falta que su empresa lo revise, asigne responsables y lo apruebe.",
                "nose": "No lo sabemos con este escaneo: sin escaneo no hay datos para proponer un plan.",
                "revisar": "Cree un plan propio con `pqc-scan reporte-tecnico` y edite fechas y responsables en `plan.json`."},
            "proveedores": {
                "pregunta": "¿Qué proveedores dependen de criptografía vieja o no han confirmado protección postcuántica?",
                "si": "Sí: {n} proveedores detectados sin protección postcuántica confirmada ({lista}).",
                "no": "No: los {de} proveedores detectados ya tienen protección postcuántica con fuente pública.",
                "nose": "No lo sabemos con este escaneo: no se revisaron proveedores.",
                "revisar": "Ejecute `pqc-scan proveedores` y use la guía de qué pedirle a cada uno (`pqc-scan guia-proveedores`)."},
            "frecuencia": {
                "pregunta": "¿Revisan su criptografía de forma periódica?",
                "si": "Sí: hay escaneos de {n} fechas distintas; el último es del {ultimo} y entre una fecha y otra pasan en promedio {dias} días.",
                "parcial": "Parcial: {motivo}",
                "motivo_uno": "solo hay escaneos de {n} fecha(s), la última {ultimo}; con tan pocos no se sabe cada cuánto se revisa.",
                "motivo_viejo": "el último escaneo del historial es del {ultimo}, hace más de 180 días respecto de este reporte.",
                "nose": "No lo sabemos con este escaneo: no hay escaneos ni historial.",
                "revisar": "Guarde cada escaneo con `pqc-scan historial guardar` y programe una revisión en GitHub Actions (`pqc-scan ci`)."},
            "vencimientos": {
                "pregunta": "¿Hay credenciales digitales vencidas o a punto de vencer?",
                "si": "Sí: {n} vencidas o por vencer en los próximos 30 días.",
                "no": "No: las {de} credenciales digitales encontradas tienen más de 30 días de vigencia.",
                "nose": "No lo sabemos con este escaneo: no se leyó el vencimiento de ninguna credencial digital.",
                "revisar": "Escanee sus servidores y las carpetas con credenciales digitales; revise las que administra un proveedor."},
            "dependencias": {
                "pregunta": "¿Las librerías de terceros que usan incluyen criptografía vieja o sin soporte postcuántico?",
                "si": "Sí: se detectaron {n} librerías o configuraciones de terceros con criptografía vieja o sin soporte postcuántico.",
                "no": "No: no se detectó ninguna en lo escaneado ({ambito}).",
                "no_ejemplos": "No: en producción no hay; solo aparecen en pruebas o ejemplos ({n} lugares).",
                "revisar": "Escanee el código y las dependencias (`pqc-scan codigo` y `pqc-scan sbom`)."},
        },
    },
    "en": {
        "titulo": "Answers for the security questionnaire",
        "subtitulo": "Prepared from your scan data. Review them with your team before sending them to whoever asked.",
        "uso": ("What this is: short answers to common customer, insurer and auditor questions about encryption. "
                "Each one comes only from what the scan found and cites where (scanner rules and locations). "
                "If the scan has no data for a question, it says \"We do not know from this scan\" and what to check. "
                "It is an inventory and a plan, not anyone's formal opinion: what you tell anyone else is your own decision and responsibility."),
        "escaneado": "Scans used",
        "sin_escaneos": "There are no scans: every answer is \"We do not know from this scan\".",
        "ambitos": {"codigo": "code", "red": "servers and network", "sbom": "component list (SBOM)", "proveedores": "providers"},
        "conteo": "Summary: {si} Yes · {no} No · {parcial} Partial · {nose} We do not know",
        "respuesta": "Answer", "fuente": "Where it comes from", "revisar": "What to check",
        "sin_fuente": "none (no scan data)", "donde": "locations",
        "resp": {"si": "Yes", "no": "No", "parcial": "Partial", "nose": "We do not know"},
        "nose": "We do not know from this scan.",
        "escaneo_de": "{ambito} scan ({fecha})",
        "q": {
            "inventario": {
                "pregunta": "Do you have an inventory of the cryptography you use (which algorithms, where, and how old)?",
                "si": "Yes: the scan covers {ambito} and found {n} points with cryptography (red, yellow or green).",
                "parcial": "Partial: the inventory covers only {ambito}; {falta} still needs to be checked.",
                "no": "No: the scan was run ({ambito}) but found no cryptography to list.",
                "revisar": "Scan your code and your servers too (`pqc-scan codigo` and `pqc-scan red`) and save each result."},
            "tls": {
                "pregunta": "Do you use TLS 1.2 or higher on all your servers and reject old versions (SSL, TLS 1.0 and 1.1)?",
                "si": "Yes: on all {de} servers checked, it was confirmed they reject TLS 1.0 and 1.1.",
                "no": "No: {n} of {de} servers checked accept old versions or do not use TLS.",
                "parcial": "Partial: {n} of {de} servers checked accept old versions or do not use TLS, or it still needs to be confirmed that they reject them ({falta} unconfirmed).",
                "nose": "We do not know from this scan: no server was checked.",
                "revisar": "Scan your public and internal servers with `pqc-scan red HOST:PORT`."},
            "rsa_corta": {
                "pregunta": "Are there RSA keys shorter than 2048 bits?",
                "si": "Yes: {n} places with RSA under 2048 bits were detected.",
                "no": "No: none was detected in what was scanned ({ambito}).",
                "no_ejemplos": "No: none in production; it only appears in tests or examples ({n} places).",
                "revisar": "Scan the code and the servers; also check keys stored outside what was scanned (devices, providers)."},
            "hash": {
                "pregunta": "Do you use SHA-1 or MD5 in security functions (signatures, passwords, digital credentials)?",
                "si": "Yes: {n} places with SHA-1 or MD5 were detected; the scanner cannot tell whether each one is for security or for something else, so they need review.",
                "no": "No: no SHA-1 or MD5 was detected in what was scanned ({ambito}).",
                "no_ejemplos": "No: none in production; it only appears in tests or examples ({n} places).",
                "revisar": "Scan the code and the servers; check third-party systems that were not scanned."},
            "roto": {
                "pregunta": "Are there broken or very weak ciphers (DES, 3DES, RC4, RC2)?",
                "si": "Yes: {n} places with weak ciphers were detected ({lista}).",
                "no": "No: none was detected in the scanned code.",
                "no_ejemplos": "No: none in production; they only appear in tests or examples ({n} places).",
                "revisar": "Scan your company's code; this scanner checks these ciphers in code, not on devices or in third-party systems."},
            "cuantica": {
                "pregunta": "Do you use cryptography that a quantum computer could break (RSA, elliptic curves, Diffie-Hellman, DSA)?",
                "si": "Yes: {n} places with non-post-quantum cryptography were detected ({lista}). This is normal today; that is why there is a migration plan.",
                "no": "No: none was detected in what was scanned ({ambito}).",
                "no_ejemplos": "No: none in production; it only appears in tests or examples ({n} places).",
                "revisar": "Scan the code and the servers."},
            "hibrido": {
                "pregunta": "Do your public connections already use hybrid post-quantum key exchange (ML-KEM)?",
                "si": "Yes: all {de} servers checked already offer hybrid post-quantum key exchange.",
                "no": "No: none of the {de} servers checked offers it (or it could not be checked).",
                "parcial": "Partial: {n} of {de} servers checked already offer it.",
                "nose": "We do not know from this scan: no server was checked.",
                "revisar": "Scan your servers with `pqc-scan red HOST:PORT` and ask your cloud or CDN provider."},
            "plan": {
                "pregunta": "Do you have a post-quantum migration plan, with dates?",
                "si": "Yes: there is a staged plan (S0 to S4) with a target date for each stage, taken from the plan file you provided.",
                "parcial": "Partial: this report proposes a staged plan (S0 to S4) with suggested dates; your company still needs to review it, assign owners and approve it.",
                "nose": "We do not know from this scan: without a scan there is no data to propose a plan.",
                "revisar": "Create your own plan with `pqc-scan reporte-tecnico` and edit dates and owners in `plan.json`."},
            "proveedores": {
                "pregunta": "Which providers depend on old cryptography or have not confirmed post-quantum protection?",
                "si": "Yes: {n} detected providers without confirmed post-quantum protection ({lista}).",
                "no": "No: all {de} detected providers already have post-quantum protection with a public source.",
                "nose": "We do not know from this scan: no providers were checked.",
                "revisar": "Run `pqc-scan proveedores` and use the guide on what to ask each one (`pqc-scan guia-proveedores`)."},
            "frecuencia": {
                "pregunta": "Do you review your cryptography on a regular basis?",
                "si": "Yes: there are scans from {n} different dates; the latest is from {ultimo} and the dates are on average {dias} days apart.",
                "parcial": "Partial: {motivo}",
                "motivo_uno": "there are scans from only {n} date(s), the latest {ultimo}; with so few it is not known how often it is reviewed.",
                "motivo_viejo": "the latest scan in the history is from {ultimo}, more than 180 days before this report.",
                "nose": "We do not know from this scan: there are no scans or history.",
                "revisar": "Save each scan with `pqc-scan historial guardar` and schedule a review in GitHub Actions (`pqc-scan ci`)."},
            "vencimientos": {
                "pregunta": "Are there digital credentials (certificates) expired or about to expire?",
                "si": "Yes: {n} expired or expiring within 30 days.",
                "no": "No: all {de} digital credentials found have more than 30 days left.",
                "nose": "We do not know from this scan: no digital credential expiry date was read.",
                "revisar": "Scan your servers and the folders with digital credentials; check those managed by a provider."},
            "dependencias": {
                "pregunta": "Do the third-party libraries you use include old cryptography or lack post-quantum support?",
                "si": "Yes: {n} third-party libraries or settings with old cryptography or without post-quantum support were detected.",
                "no": "No: none was detected in what was scanned ({ambito}).",
                "no_ejemplos": "No: none in production; they only appear in tests or examples ({n} places).",
                "revisar": "Scan the code and the dependencies (`pqc-scan codigo` and `pqc-scan sbom`)."},
        },
    },
}
