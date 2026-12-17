"""Subcomando `pqc-scan politica`: compara un servidor TLS contra un perfil (moderno o intermedio). R35 O-060 #8.

Los perfiles están en `tepantli/datos/perfiles_tls.json`, tecleados por nosotros citando TLSRef 6.0 (MPL-2.0: no se
copió ningún archivo). Es una vara de medir, no una certificación. Pasivo: solo se conecta a los servidores que escribes
(una conexión normal, la prueba de versiones y, si es TLS 1.3, un saludo corto para el intercambio de llaves).

Código de salida: 0 = pasa; 1 = algún campo no pasa; 2 = error de uso; 3 = nada falló pero algún campo NO SE PUDO
CONFIRMAR (gris): nunca se da por pasado. (El archivo `tepantli-politica.yml` es del comando `codigo`, no de este.)
"""
from __future__ import annotations

import argparse
import ssl
import sys

from .. import recursos
from ..modelo import Hallazgo, Resultado
from .. import textos_politica
from . import datos_ssh, tls, versiones
from . import starttls as _st
from .cli import parsear_objetivo

PASA, NO_PASA, NO_CONFIRMADO = "pasa", "no_pasa", "no_confirmado"
_CURVAS = {"secp256r1": "prime256v1", "secp384r1": "secp384r1"}
_ROTULO = {"es": {PASA: "PASA", NO_PASA: "NO PASA", NO_CONFIRMADO: "NO SE PUDO CONFIRMAR"},
           "en": {PASA: "PASS", NO_PASA: "FAIL", NO_CONFIRMADO: "COULD NOT CONFIRM"}}

DESCRIPCION = textos_politica.DESCRIPCION


def cargar_perfiles() -> dict:
    return recursos.leer_json(recursos.paquete("perfiles_tls.json"))


def _campo(nombre: str, estado: str, esperado_es: str, esperado_en: str, visto_es: str, visto_en: str,
           grave: bool = False) -> dict:
    return {"campo": nombre, "estado": estado, "esperado_es": esperado_es, "esperado_en": esperado_en,
            "visto_es": visto_es, "visto_en": visto_en, "grave": grave}


def _versiones(perfil: dict, v: dict) -> list[dict]:
    """Una fila por versión TLS: ¿se aceptó lo que el perfil permite y se rechazó lo que no?"""
    out = []
    permitidas = set(perfil["versiones"])
    for ver in ("1.0", "1.1", "1.2", "1.3"):
        r = v[ver]
        est = r["estado"]
        if ver in permitidas:
            esp_es, esp_en = f"TLS {ver} permitido", f"TLS {ver} allowed"
            if est == "si":
                out.append(_campo(f"tls_{ver}", PASA, esp_es, esp_en, f"acepta TLS {ver}", f"accepts TLS {ver}"))
            elif est == "no" and len(perfil["versiones"]) == 1:
                out.append(_campo(f"tls_{ver}", NO_PASA, f"TLS {ver} obligatorio", f"TLS {ver} required",
                                  f"rechaza TLS {ver}", f"rejects TLS {ver}"))
            elif est == "no_comprobado":
                out.append(_campo(f"tls_{ver}", NO_CONFIRMADO, esp_es, esp_en, f"no se pudo probar: {r['motivo']}",
                                  f"could not be tested: {r['motivo']}"))
            # con varias versiones permitidas, rechazar una no es falla si se acepta otra (se revisa abajo)
        else:
            esp_es, esp_en = f"TLS {ver} rechazado", f"TLS {ver} rejected"
            if est == "no":
                out.append(_campo(f"tls_{ver}", PASA, esp_es, esp_en, f"rechaza TLS {ver} (confirmado)",
                                  f"rejects TLS {ver} (confirmed)"))
            elif est == "si":
                out.append(_campo(f"tls_{ver}", NO_PASA, esp_es, esp_en, f"acepta TLS {ver}", f"accepts TLS {ver}",
                                  grave=ver in ("1.0", "1.1")))
            else:
                out.append(_campo(f"tls_{ver}", NO_CONFIRMADO, esp_es, esp_en, f"no se pudo probar: {r['motivo']}",
                                  f"could not be tested: {r['motivo']}"))
    if len(perfil["versiones"]) > 1 and not any(v[x]["estado"] == "si" for x in perfil["versiones"]):
        if all(v[x]["estado"] == "no" for x in perfil["versiones"]):
            out.append(_campo("versiones_permitidas", NO_PASA, "al menos " + " o ".join(perfil["versiones"]),
                              "at least " + " or ".join(perfil["versiones"]), "no acepta ninguna", "accepts none"))
    return out


def _cifrado(perfil: dict, datos: dict, info: dict) -> dict:
    ver, cif = info.get("version"), info.get("cifrado")
    if not cif:
        return _campo("cifrado", NO_CONFIRMADO, "una suite del perfil", "a profile suite",
                      "no se vio la suite negociada", "the negotiated suite was not seen")
    if ver == "TLSv1.3":
        ok, lista = cif in perfil["suites_tls13"], perfil["suites_tls13"]
        iana = cif
    else:
        iana = datos["openssl_a_iana"].get(cif)
        ok, lista = (iana in perfil["suites_tls12"]) if iana else False, perfil["suites_tls12"]
    nota_es = " (solo se revisó la suite que negoció, no se enumeran todas)"
    nota_en = " (only the negotiated suite was checked; they are not all enumerated)"
    esp_es, esp_en = "una de: " + ", ".join(lista) if lista else "ninguna en TLS 1.2", \
        "one of: " + ", ".join(lista) if lista else "none in TLS 1.2"
    return _campo("cifrado", PASA if ok else NO_PASA, esp_es, esp_en,
                  f"{iana or cif} en {ver}{nota_es}", f"{iana or cif} on {ver}{nota_en}")


def _certificado(perfil: dict, cadena: list[bytes]) -> list[dict]:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if not cadena:
        return [_campo("certificado", NO_CONFIRMADO, "certificado del perfil", "profile certificate",
                       "no se vio ningún certificado", "no certificate was seen")]
    try:
        c = x509.load_der_x509_certificate(cadena[0])
        k = c.public_key()
    except Exception as e:  # noqa: BLE001
        return [_campo("certificado", NO_CONFIRMADO, "certificado del perfil", "profile certificate",
                       f"no se pudo leer: {e}", f"could not be read: {e}")]
    cp = perfil["certificado"]
    out = []
    if isinstance(k, rsa.RSAPublicKey):
        tipo, detalle = "rsa", f"RSA-{k.key_size}"
    elif isinstance(k, ec.EllipticCurvePublicKey):
        tipo, detalle = "ecdsa", _CURVAS.get(k.curve.name, k.curve.name)
    else:
        tipo, detalle = "otro", type(k).__name__
    ok_tipo = tipo in cp["tipos"]
    out.append(_campo("certificado_tipo", PASA if ok_tipo else NO_PASA, "llave " + " o ".join(cp["tipos"]),
                      "key " + " or ".join(cp["tipos"]), f"llave {detalle}", f"key {detalle}"))
    if tipo == "rsa" and ok_tipo and cp.get("rsa_min"):
        ok = k.key_size >= cp["rsa_min"]
        out.append(_campo("certificado_tamano", PASA if ok else NO_PASA, f"RSA de {cp['rsa_min']} bits o más",
                          f"RSA of {cp['rsa_min']} bits or more", f"{k.key_size} bits", f"{k.key_size} bits", grave=not ok))
    if tipo == "ecdsa":
        ok = detalle in cp["curvas"]
        out.append(_campo("certificado_curva", PASA if ok else NO_PASA, "curva " + " o ".join(cp["curvas"]),
                          "curve " + " or ".join(cp["curvas"]), f"curva {detalle}", f"curve {detalle}"))
    firma = getattr(c.signature_algorithm_oid, "_name", None) or c.signature_algorithm_oid.dotted_string
    ok = firma in cp["firmas"]
    out.append(_campo("certificado_firma", PASA if ok else NO_PASA, "firma " + " o ".join(cp["firmas"]),
                      "signature " + " or ".join(cp["firmas"]), f"firma {firma}", f"signature {firma}"))
    return out


def _intercambio(info: dict, sonda: dict) -> dict:
    """El perfil lista X25519MLKEM768 como grupo aceptable (primero): se reporta si el servidor lo acepta."""
    if info.get("version") != "TLSv1.3":
        return _campo("intercambio", NO_CONFIRMADO, "grupo del perfil (X25519MLKEM768, X25519, prime256v1, secp384r1)",
                      "profile group (X25519MLKEM768, X25519, prime256v1, secp384r1)",
                      f"se negoció {info.get('version')}: el grupo no se puede ver sin TLS 1.3",
                      f"{info.get('version')} was negotiated: the group cannot be seen without TLS 1.3")
    if sonda["resultado"] == "si":
        return _campo("intercambio", PASA, "X25519MLKEM768 aceptable", "X25519MLKEM768 acceptable",
                      f"acepta {sonda.get('grupo_nombre')}", f"accepts {sonda.get('grupo_nombre')}")
    if sonda["resultado"] == "no":
        return _campo("intercambio", PASA, "grupo de la lista del perfil", "group from the profile list",
                      "grupo clásico, sin ML-KEM (el perfil lo permite; con ML-KEM se protege mejor)",
                      "classical group, no ML-KEM (the profile allows it; ML-KEM protects better)")
    return _campo("intercambio", NO_CONFIRMADO, "grupo del perfil", "profile group",
                  f"no se pudo confirmar: {sonda['motivo']}", f"could not confirm: {sonda['motivo']}")


def comparar_servidor(host: str, puerto: int, perfil_id: str, timeout: float = 5.0, pausa: float = 0.0,
                      starttls: str | None = None) -> dict:
    """Compara UN servidor con el perfil. Devuelve {"servidor", "perfil", "estado", "campos": [...]}."""
    datos = cargar_perfiles()
    perfil = datos["perfiles"][perfil_id]
    objetivo = f"{host}:{puerto}"
    try:
        info = tls.conectar(host, puerto, timeout, starttls)
    except (OSError, ssl.SSLError, _st.SinTLS) as e:
        campos = [_campo("conexion", NO_CONFIRMADO, "poder conectar", "being able to connect",
                         f"no se pudo conectar: {e}", f"could not connect: {e}")]
        return {"servidor": objetivo, "perfil": perfil_id, "estado": NO_CONFIRMADO, "campos": campos}
    campos: list[dict] = []
    v = versiones.enumerar(host, puerto, timeout, starttls)
    campos += _versiones(perfil, v)
    campos.append(_cifrado(perfil, datos, info))
    if info.get("version") == "TLSv1.3":
        sonda = tls.sonda_hibrido(host, puerto, timeout, starttls)
    else:
        sonda = {"resultado": "desconocido", "motivo": "sin TLS 1.3"}
    campos.append(_intercambio(info, sonda))
    campos += _certificado(perfil, info.get("cadena") or [])
    estado = (NO_PASA if any(c["estado"] == NO_PASA for c in campos)
              else NO_CONFIRMADO if any(c["estado"] == NO_CONFIRMADO for c in campos) else PASA)
    return {"servidor": objetivo, "perfil": perfil_id, "estado": estado, "campos": campos,
            "deja_fuera_es": perfil["deja_fuera_es"], "deja_fuera_en": perfil["deja_fuera_en"]}


def hallazgos_de(res: dict) -> list[Hallazgo]:
    """Un hallazgo por campo que no pasa (o que no se pudo confirmar); lo que pasa solo va en `servidores`."""
    out = []
    for c in res["campos"]:
        if c["estado"] == PASA:
            continue
        gris = c["estado"] == NO_CONFIRMADO
        regla = "PQC-PERFIL-GRIS-001" if gris else ("PQC-PERFIL-002" if c["grave"] else "PQC-PERFIL-001")
        nivel = "amarillo" if (gris or not c["grave"]) else "rojo"
        out.append(Hallazgo(
            regla=regla, nivel=nivel, categoria="tls", algoritmo=f"perfil {res['perfil']}: {c['campo']}",
            explicacion_es=(f"{res['servidor']} no se pudo confirmar contra el perfil {res['perfil']} en «{c['campo']}»: "
                            f"{c['visto_es']}." if gris else
                            f"{res['servidor']} no pasa el perfil {res['perfil']} en «{c['campo']}»: se esperaba "
                            f"{c['esperado_es']} y se vio {c['visto_es']}."),
            arreglo_es=("Vuelve a correr la revisión; sin confirmarlo no se puede dar por pasado." if gris else
                        "Cambia la configuración TLS del servidor para acercarla al perfil (`pqc-scan arreglar tls` propone el cambio en una copia)."),
            explicacion_en=(f"{res['servidor']} could not be confirmed against the {res['perfil']} profile on '{c['campo']}': "
                            f"{c['visto_en']}." if gris else
                            f"{res['servidor']} does not pass the {res['perfil']} profile on '{c['campo']}': expected "
                            f"{c['esperado_en']}, saw {c['visto_en']}."),
            arreglo_en=("Run the check again; without confirming it, it cannot be counted as passed." if gris else
                        "Change the server's TLS configuration to match the profile (`pqc-scan arreglar tls` proposes the change in a copy)."),
            objetivo=res["servidor"], evidencia={"campo": c["campo"], "perfil": res["perfil"],
                                                 **({"estado": "no_confirmado"} if gris else {})}))
    return out


def imprimir(resultados: list[dict], idioma: str, f) -> None:
    en = idioma == "en"
    r_ = _ROTULO["en" if en else "es"]
    for r in resultados:
        print(f"\n{r['servidor']}  {'profile' if en else 'perfil'}: {r['perfil']}  ->  {r_[r['estado']]}", file=f)
        for c in r["campos"]:
            print(f"  [{r_[c['estado']]:<20}] {c['campo']}: {c['visto_en' if en else 'visto_es']}", file=f)
            if c["estado"] != PASA:
                print(f"{'':25}{'expected' if en else 'se esperaba'}: {c['esperado_en' if en else 'esperado_es']}", file=f)
        if r.get("deja_fuera_es"):
            print(f"  {'Clients left out' if en else 'Clientes que se quedarían fuera'}: "
                  f"{r['deja_fuera_en' if en else 'deja_fuera_es']}", file=f)


def registrar(sub) -> None:
    p = sub.add_parser("politica", help="Compara un servidor TLS contra el perfil moderno o intermedio (pasa o no pasa, por campo).",
                       description=DESCRIPCION, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("objetivos", nargs="*", metavar="HOST[:PUERTO]", help="servidores TLS a comparar (puerto 443 por defecto)")
    p.add_argument("--perfil", choices=("moderno", "intermedio"), default="intermedio",
                   help="perfil contra el que se compara (por defecto intermedio)")
    p.add_argument("--propuesta-ssh", metavar="CARPETA",
                   help="no se conecta a nadie: escribe en CARPETA (una copia, nunca en /etc) el archivo propuesto de endurecimiento de SSH "
                        "de tu distro (guías de ssh-audit, MIT) y lista los pasos a mano; nada se aplica")
    p.add_argument("--os-release", metavar="ARCHIVO", default="/etc/os-release",
                   help="con --propuesta-ssh: archivo os-release de la distro del servidor (por defecto /etc/os-release)")
    p.add_argument("--json", metavar="SALIDA", help="guarda el resultado en JSON")
    p.add_argument("--timeout", type=float, default=5.0, help="segundos por conexión (5)")
    p.add_argument("--pausa", type=float, default=0.0, metavar="SEG", help="segundos de pausa entre conexiones (0)")
    p.set_defaults(ejecutar=ejecutar)


def _propuesta_ssh(args) -> int:
    try:
        with open(args.os_release, encoding="utf-8", errors="replace") as f:
            texto = f.read(65536)
    except OSError as e:
        raise ValueError(f"no se pudo leer {args.os_release}: {e}") from None
    en = getattr(args, "_idioma", "es") == "en"
    prop = datos_ssh.proponer_endurecimiento(texto, "en" if en else "es")
    if prop.get("sin_guia"):
        print(prop["aviso"], file=sys.stderr)
        return 3     # no se pudo proponer: gris, no «hecho»
    ruta = datos_ssh.escribir_propuesta(prop, args.propuesta_ssh)
    print(f"{'Proposed file written (a copy; nothing applied)' if en else 'Archivo propuesto escrito (una copia; no se aplicó nada)'}: {ruta}")
    print(f"{'Reference guide' if en else 'Guía de referencia'}: {prop['guia']}")
    for i, paso in enumerate(prop["pasos"], 1):
        print(f"  {i}. {paso}")
    for a in prop["avisos"]:
        print(f"  ! {a}")
    return 0


def ejecutar(args) -> Resultado | int:
    if args.propuesta_ssh:
        if args.objetivos:
            raise ValueError("--propuesta-ssh no se conecta a nadie: no se junta con servidores")
        return _propuesta_ssh(args)
    if not args.objetivos:
        raise ValueError("indica al menos un HOST[:PUERTO] o usa --propuesta-ssh")
    if len(args.objetivos) > 20:
        raise ValueError("máximo 20 servidores por corrida en `politica`")
    resultados = []
    hallazgos: list[Hallazgo] = []
    import time
    for k, t in enumerate(args.objetivos):
        host, puerto = parsear_objetivo(t, 443)
        if k and args.pausa > 0:
            time.sleep(args.pausa)
        r = comparar_servidor(host, puerto, args.perfil, args.timeout, args.pausa)
        resultados.append(r)
        hallazgos += hallazgos_de(r)
    imprimir(resultados, getattr(args, "_idioma", "es"), sys.stderr)
    res = Resultado(tipo="politica", objetivo=", ".join(args.objetivos), hallazgos=hallazgos)
    res.servidores = resultados
    if any(r["estado"] == NO_PASA for r in resultados):
        args.falla_en = "amarillo"          # no pasar el perfil es salida 1 aunque solo sea amarillo
    return res
