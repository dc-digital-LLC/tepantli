"""`pqc-scan entrada`: preguntas de entrada de 5 minutos para el dueño que no programa (O-057, punto #13).

Diez preguntas sencillas (sí/no) sobre qué datos guarda el negocio y qué firmas necesita que sigan siendo
verificables. De ahí salen, con la cuenta de Mosca de plan.py, las clases de datos con su horizonte en años, y se separa
«grabar ahora, abrir después» (datos que deben seguir secretos) de «falsificar después» (firmas que deben seguir
siendo verdaderas). Termina en «corre el escáner».

Todo local: sin correo, sin red, sin archivos de entrada; las respuestas no se guardan ni se mandan. Las preguntas
y la tabla de horizontes son nuestras (no se copiaron de ningún cuestionario ajeno). Los años son valores de partida
que el dueño puede cambiar y que debe confirmar con su contador o abogado: NO es consejo legal.
"""
from __future__ import annotations

import datetime as _dt
import sys

from . import plan as _plan

AVISO = {"es": "Esto no es consejo legal. Los años son valores de partida: confírmalos con tu contador o abogado. "
               "No es una certificación ni una promesa de cumplimiento.",
         "en": "This is not legal advice. The years are starting values: confirm them with your accountant or lawyer. "
               "It is not a certification or a promise of compliance."}

MIGRAR_ANIOS = 3        # Y de Mosca por defecto: años que tarda una empresa chica en migrar (suposición, editable)
FIRMA_ANIOS = 10        # cuántos años debe seguir siendo verdadera una firma, por defecto

# id: (años de partida, tipo, pregunta ES, pregunta EN, nombre ES, nombre EN)
CLASES = {
    "fiscal": (5, "secreto", "¿Guardas facturas (CFDI), contabilidad o datos fiscales?",
               "Do you keep invoices (CFDI), accounting or tax data?", "Datos fiscales y contabilidad", "Tax and accounting data"),
    "personales": (10, "secreto", "¿Guardas datos personales de clientes (nombre, correo, teléfono, domicilio)?",
                   "Do you keep customers' personal data (name, email, phone, address)?",
                   "Datos personales de clientes (LFPDPPP en México)", "Customers' personal data"),
    "laborales": (10, "secreto", "¿Guardas datos de nómina o de tus empleados?",
                  "Do you keep payroll or employee data?", "Nómina y datos de empleados", "Payroll and employee data"),
    "salud": (20, "secreto", "¿Guardas datos de salud (expedientes, estudios, seguros médicos)?",
              "Do you keep health data (records, tests, medical insurance)?", "Datos de salud", "Health data"),
    "bancarios": (10, "secreto", "¿Guardas datos bancarios o de pagos (cuentas, tarjetas, transferencias)?",
                  "Do you keep banking or payment data (accounts, cards, transfers)?", "Datos bancarios y de pagos", "Banking and payment data"),
    "secretos": (15, "secreto", "¿Tienes secretos del negocio (fórmulas, diseños, código propio, listas de clientes)?",
                 "Do you have trade secrets (formulas, designs, own code, customer lists)?",
                 "Secretos del negocio", "Trade secrets"),
    "contratos": (10, "secreto", "¿Guardas contratos o documentos legales que deben seguir en reserva?",
                  "Do you keep contracts or legal documents that must stay confidential?", "Contratos y documentos legales", "Contracts and legal documents"),
    "firmas": (FIRMA_ANIOS, "firma", "¿Firmas facturas, contratos o documentos (e.firma, firma electrónica) que deben poder comprobarse años después?",
               "Do you sign invoices, contracts or documents (e-signature) that must be verifiable years later?",
               "Firmas que deben seguir siendo verdaderas", "Signatures that must stay valid"),
    "dispositivos": (15, "firma", "¿Vendes o instalas aparatos o programas que deben confiar en tus actualizaciones firmadas por muchos años?",
                     "Do you sell or install devices or software that must trust your signed updates for many years?",
                     "Actualizaciones firmadas de aparatos o programas", "Signed updates for devices or software"),
}
PREGUNTA_FINAL = {"es": "¿Quién administra tus servidores, sitio web y correo?: tu equipo, un proveedor o no lo sabes (esto no cambia la cuenta; ayuda a saber a quién pedirle cambios).",
                  "en": "Who runs your servers, website and email: your team, a vendor, or you do not know (this does not change the math; it tells you who to ask for changes)."}
SIGUIENTE = {"es": "Siguiente paso: corre el escáner en tu computadora: «pqc-scan codigo .» (código) y «pqc-scan red tu-dominio.com» (servidores). "
                   "Tus datos no salen de tu computadora.",
             "en": "Next step: run the scanner on your computer: \"pqc-scan codigo .\" (code) and \"pqc-scan red your-domain.com\" (servers). "
                   "Your data never leaves your computer."}
TIPOS = {"es": {"secreto": "grabar ahora, abrir después", "firma": "falsificar después"},
         "en": {"secreto": "record now, open later", "firma": "forge later"}}
DESC = {"es": {"secreto": "alguien puede copiar hoy los datos cifrados y abrirlos cuando exista una computadora cuántica",
               "firma": "alguien podría falsificar la firma cuando exista una computadora cuántica"},
        "en": {"secreto": "someone can copy the encrypted data today and open it when a quantum computer exists",
               "firma": "someone could forge the signature once a quantum computer exists"}}
URGENCIA = {"es": {3: "tarde: empieza ya", 2: "justo: planéalo este año", 1: "a tiempo, sin dejarlo"},
            "en": {3: "late: start now", 2: "tight: plan it this year", 1: "on time, do not leave it"}}


def preguntas(idioma: str = "es") -> list[tuple[str, str]]:
    i = 3 if idioma == "en" else 2
    return [(k, v[i]) for k, v in CLASES.items()]


def evaluar(si: dict[str, int | None], idioma: str = "es", anio: int | None = None, migrar_anios: int = MIGRAR_ANIOS) -> dict:
    """`si`: {clase: años o None}; solo las clases con respuesta «sí» (None = usa los años de partida).

    Devuelve las clases con horizonte X, la cuenta de Mosca (X + años para migrar contra los años que faltan
    para la amenaza del plan) y su tipo. Función pura: la fecha se recibe, no se lee.
    """
    desconocidas = set(si) - set(CLASES)
    if desconocidas:
        raise ValueError("clase desconocida: " + ", ".join(sorted(desconocidas)))
    anio = anio or _dt.date.today().year
    z = _plan.plan_por_defecto(_dt.date(anio, 1, 1))["quantum_threat_year"] - anio
    filas = []
    for k in CLASES:
        if k not in si:
            continue
        x = si[k] if si[k] is not None else CLASES[k][0]
        if not isinstance(x, int) or isinstance(x, bool) or x < 0:
            raise ValueError("los años deben ser un entero mayor o igual a 0")
        factor = _plan.mosca_factor(x, migrar_anios, z)
        filas.append({"clase": k, "nombre": CLASES[k][5 if idioma == "en" else 4], "tipo": CLASES[k][1], "anios": x,
                      "mosca": factor})
    filas.sort(key=lambda f: (-f["mosca"], -f["anios"], f["clase"]))
    return {"idioma": idioma, "anio": anio, "anios_para_amenaza": z, "migrar_anios": migrar_anios, "clases": filas,
            "aviso": AVISO[idioma], "siguiente": SIGUIENTE[idioma]}


def a_markdown(d: dict) -> str:
    en = d["idioma"] == "en"
    L = ["# " + ("Starting questions: what do you need to protect?" if en else "Preguntas de entrada: ¿qué necesitas proteger?"), "",
         f"> {d['aviso']}", ""]
    if not d["clases"]:
        L += [("You answered no to everything: there is no data class with a long horizon to start from. Run the scanner anyway; "
               "it looks at what your code and servers really use." if en else
               "Respondiste no a todo: no hay clases de datos con horizonte largo para empezar. Corre el escáner de todos modos: "
               "mira lo que de verdad usan tu código y tus servidores."), ""]
    else:
        L += [(f"Math: years it must stay secret or valid + {d['migrar_anios']} years to migrate, against the {d['anios_para_amenaza']} "
               f"years left until {d['anio'] + d['anios_para_amenaza']} (planning assumption, not a prediction)." if en else
               f"Cuenta: años que debe seguir secreto o válido + {d['migrar_anios']} años para migrar, contra los {d['anios_para_amenaza']} "
               f"años que faltan para {d['anio'] + d['anios_para_amenaza']} (supuesto de planeación, no una predicción)."), ""]
        for c in d["clases"]:
            L.append(f"- **{c['nombre']}**: {c['anios']} {'years' if en else 'años'} · {TIPOS[d['idioma']][c['tipo']]} "
                     f"({DESC[d['idioma']][c['tipo']]}) · {URGENCIA[d['idioma']][c['mosca']]}")
        L.append("")
    L += [d["siguiente"], ""]
    return "\n".join(L)


def _parsear(valor: str) -> dict[str, int | None]:
    out: dict[str, int | None] = {}
    for trozo in (valor or "").split(","):
        trozo = trozo.strip()
        if not trozo:
            continue
        k, _, anios = trozo.partition("=")
        out[k.strip()] = int(anios) if anios.strip() else None
    return out


def registrar(sub) -> None:
    c = sub.add_parser("entrada", help="Preguntas de entrada de 5 minutos: qué datos guardas y cuántos años deben seguir protegidos (local, sin red)")
    c.add_argument("--si", help="clases con respuesta «sí», separadas por coma; opcional «clase=años» (por ejemplo salud=25). Sin esto se pregunta una por una")
    c.add_argument("--listar", action="store_true", help="solo muestra las preguntas y los nombres de clase")
    c.add_argument("--idioma", choices=("es", "en"), default="es", help="idioma de las respuestas (es o en)")
    c.add_argument("--md", help="archivo Markdown de salida (si no, se imprime)")
    c.set_defaults(ejecutar=ejecutar)


def ejecutar(args) -> int:
    idioma = args.idioma
    if args.listar:
        for k, q in preguntas(idioma):
            print(f"{k}: {q}")
        print(PREGUNTA_FINAL[idioma])
        print(AVISO[idioma])
        return 0
    try:
        if args.si is not None:
            si = _parsear(args.si)
        else:
            si = {}
            for k, q in preguntas(idioma):
                r = input(f"{q} [s/n] " if idioma == "es" else f"{q} [y/n] ").strip().lower()
                if r in ("s", "si", "sí", "y", "yes"):
                    si[k] = None
            print(PREGUNTA_FINAL[idioma])
        d = evaluar(si, idioma)
    except (ValueError, EOFError) as e:
        print(("Entrada no válida: " if idioma == "es" else "Invalid input: ") + str(e), file=sys.stderr)
        return 2
    texto = a_markdown(d)
    if args.md:
        from ..seguro import escribir_atomico
        escribir_atomico(args.md, texto.encode("utf-8"), 0o644)
        print(("Listo: " if idioma == "es" else "Done: ") + args.md)
    else:
        sys.stdout.write(texto)
    return 0
