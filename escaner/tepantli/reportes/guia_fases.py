"""Preguntas de la guía de proveedores agrupadas por fase LATICE (ASD/ACSC con CISA y NSA).

Preguntas propias (no se copia el texto del documento). Orden de cada lista: e.firma, PAC, banco, correo
(= GRUPOS_FASE). Nombres de fase de ASD confirmados (R35.2b, 2026-12-17, por resumen de búsqueda; el PDF no se abrió).
"""
from __future__ import annotations

GRUPOS_FASE = ("efirma", "pac", "banco", "correo")

# (letras, nombre, pregunta guía, [preguntas por grupo])
FASES = {
    "es": [
        ('L', 'Ubicar', '¿qué criptografía usa y dónde?', [
            '¿Qué algoritmos de firma y de hash usan hoy mi e.firma y mis sellos? ¿Dónde está publicado?',
            '¿Qué algoritmos usan en el sellado y timbrado, y en la conexión con mi sistema (API, portal)? ¿Tienen una lista de la criptografía que usa su servicio?',
            '¿Qué algoritmos protegen mi banca en línea y la conexión de mi integración (API, host-to-host)? ¿Qué parte depende de proveedores de ustedes?',
            '¿Qué algoritmos usan las conexiones de mi correo (SMTP, IMAP, web) y la firma o el cifrado de mensajes?',
        ]),
        ('A', 'Evaluar', '¿qué protege y qué tan delicado es?', [
            '¿Qué trámites míos dependen de la e.firma y por cuánto tiempo deben seguir siendo válidos y comprobables sus documentos?',
            '¿Cuánto tiempo guardan mis facturas y sellos, y qué pasa con la validez de lo ya timbrado cuando cambie el algoritmo?',
            '¿Qué datos míos (cuentas, transferencias) siguen siendo sensibles por años, y cómo los protegen contra quien los guarde hoy para abrirlos después?',
            '¿Cuánto tiempo se conservan mis correos y copias, y quién tiene acceso a las llaves que los protegen?',
        ]),
        ('T', 'Priorizar', '¿en qué orden y cuándo lo cambian?', [
            '¿Hay un calendario o anuncio oficial de cambio? ¿Dónde lo publicarán?',
            '¿Qué orden de cambio siguen (conexión, sellos, firma) y qué fecha o ventana tienen prevista? ¿Está alineada con las metas oficiales que apliquen?',
            '¿Cuál es su hoja de ruta por escrito y qué servicios van primero?',
            '¿Qué servicios van primero y qué falta para tener intercambio híbrido con ML-KEM en todas las conexiones?',
        ]),
        ('I', 'Implementar', '¿qué ya hay y qué tengo que activar?', [
            '¿Habrá algo que yo deba renovar, regenerar o instalar? ¿Con qué aviso?',
            '¿Qué versión de su servicio ya trae algoritmos postcuánticos (ML-KEM, ML-DSA, SLH-DSA)? ¿Qué debo cambiar en mi sistema, y puedo probarlo antes en un ambiente de pruebas?',
            '¿Qué debo cambiar en mis llaves, firmas o integración? ¿Hay ambiente de pruebas?',
            '¿Es una opción de mi panel de administración o ya viene activa? ¿Qué clientes o dispositivos viejos dejarían de conectarse?',
        ]),
        ('C, E', 'Comunicar y capacitar', '¿cómo y quién me avisa?', [
            '¿Qué canal oficial debo vigilar (sitio, boletín) y quién en mi despacho contable lo revisa?',
            '¿Con cuánto tiempo y por qué medio me avisan cambios? ¿Hay contacto técnico y documentación de avance?',
            '¿Quién es mi contacto técnico para este tema (no solo el ejecutivo)? ¿Cómo me avisan los cambios?',
            '¿Dónde están las notas de versión y el centro de ayuda para el tema? ¿Hay guía para mis administradores?',
        ]),
    ],
    "en": [
        ('L', 'Locate', 'what cryptography is used and where?', [
            'Which signature and hash algorithms do my e.firma and seals use today? Where is it published?',
            'Which algorithms do you use for sealing and stamping, and for the connection to my system (API, portal)? Do you have a list of the cryptography your service uses?',
            'Which algorithms protect my online banking and my integration connection (API, host-to-host)? Which parts depend on your own suppliers?',
            'Which algorithms do my email connections (SMTP, IMAP, web) and message signing or encryption use?',
        ]),
        ('A', 'Assess', 'what does it protect, and how sensitive is it?', [
            'Which of my filings depend on the e.firma, and for how long must those documents stay valid and verifiable?',
            'How long do you keep my invoices and seals, and what happens to the validity of what is already stamped when the algorithm changes?',
            'Which of my data (accounts, transfers) stays sensitive for years, and how is it protected against someone storing it today to open it later?',
            'How long are my emails and copies kept, and who has access to the keys that protect them?',
        ]),
        ('T', 'Triage', 'in what order and when do you change?', [
            'Is there an official schedule or announcement of the change? Where will it be published?',
            'In what order do you change things (connection, seals, signature), and what date or window is planned? Is it aligned with the official goals that apply?',
            'What is your written roadmap, and which services go first?',
            'Which services go first, and what is missing to have hybrid ML-KEM key exchange on every connection?',
        ]),
        ('I', 'Implement', 'what exists and what must I turn on?', [
            'Will I have to renew, regenerate or install anything? With what notice?',
            'Which version of your service already includes post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA)? What must I change in my system, and can I test it first in a test environment?',
            'What must I change in my keys, signatures or integration? Is there a test environment?',
            'Is it an option in my admin panel or already on? Which old clients or devices would stop connecting?',
        ]),
        ('C, E', 'Communicate and educate', 'how and who tells me?', [
            'Which official channel should I watch (site, bulletin), and who at my accounting firm checks it?',
            'How much notice, and by what means, do you give me about changes? Is there a technical contact and progress documentation?',
            'Who is my technical contact for this topic (not only the account manager)? How are changes announced to me?',
            'Where are the release notes and help center for this topic? Is there a guide for my administrators?',
        ]),
    ],
}

# Orientación por fase tomada de la guía y las tablas de la PQCA (wg-readiness-tracking, Apache-2.0), parafraseada por nosotros.
# Fuente: https://github.com/pqca/wg-readiness-tracking (README.md «General Guidance», web-browsers.md, vendors.md), commit a6223ea6.
# Mismo orden que FASES (5 fases). Sin fechas ni precios; lo que no está en la fuente no se agrega.
FUENTE_PQCA = "https://github.com/pqca/wg-readiness-tracking"
ORIENTACION_PQCA = {
    "es": [
        "Empiece por descubrir e inventariar: sin esa higiene básica no se puede decidir dónde enfocarse.",
        "Atienda primero el riesgo de «guardar hoy para descifrar después» (HNDL/SNDL): lo que viaja y alguien guarda hoy.",
        "Orden sugerido: primero proteger los intercambios de llaves; cuando eso esté en marcha, seguir con las firmas.",
        "Si el servicio depende de TLS, sin TLS 1.3 con protección contra degradación no hay camino fiable; en una PKI privada se prevé ML-DSA en X.509. "
        "La tabla de navegadores de la PQCA marca con intercambio X25519MLKEM768 listo a Chrome 131+, Firefox 132+ (escritorio) y Safari 26+. Prefiera bibliotecas que admitan varios juegos de llaves (agilidad).",
        "La PQCA publica una lista de páginas de estado postcuántico de proveedores («mejor fuente conocida»; muchos no tienen una página única): úsela para ubicar el canal oficial.",
    ],
    "en": [
        "Start by discovering and inventorying: without that basic hygiene you cannot decide where to focus.",
        "Address the \"store now, decrypt later\" risk (HNDL/SNDL) first: what travels today and could be stored by someone.",
        "Suggested order: protect key exchanges first; once that is under way, move on to signatures.",
        "If the service relies on TLS, without TLS 1.3 with downgrade protection there is no reliable path; a private PKI is expected to move to ML-DSA in X.509. "
        "The PQCA browser table marks X25519MLKEM768 key exchange as ready for Chrome 131+, Firefox 132+ (desktop) and Safari 26+. Prefer libraries that support several keysets (agility).",
        "The PQCA publishes a list of vendor post-quantum status pages (\"best known source\"; many vendors have no single page): use it to find the official channel.",
    ],
}
