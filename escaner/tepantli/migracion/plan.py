"""`pqc-scan arreglar plan`: plan de cambio escrito (ES/EN) para TODOS los pendientes. No aplica nada.

Por cada pendiente: orden sugerido, comando exacto para ver el diff, qué probar antes y después (con
`--verificar`), cómo deshacer, rol responsable, etapa (S0-S4 de `reportes/plan.py`) y avisos.
Orden: 1) grupos híbridos con respaldo (no rompen a nadie), 2) versiones mínimas y políticas,
3) código, 4) proveedores (en paralelo), 5) certificados (al final).
Solo salen archivo, línea, regla y algoritmo: nunca el texto del código del cliente. Sin red.
"""
from __future__ import annotations

import datetime as _dt
import re
import shlex
from pathlib import Path

from ..historial.textos import aviso
from ..texto_seguro import blindar_md
from ..reportes import plan as _plan
from . import pendientes as _pend
from . import rotacion as _rot
from .codigo import LENGUAJES, lenguaje_de
from .mensajes import traducir as _msg

_CERT_EXT = (".pem", ".crt", ".cer")
_VERSIONES = re.compile(r"ssl_protocols|SSLProtocol|ssl-min-ver|min-ver|ssl_policy|política", re.I)
_GRUPOS = re.compile(r"curve|groups|Kex|X25519MLKEM768|ssl_ecdh_curve", re.I)

FASES = {
    1: ("Grupos híbridos con respaldo (no rompen a nadie)", "Hybrid groups with classical fallback (breaks nobody)"),
    2: ("Versiones mínimas y políticas", "Minimum versions and policies"),
    3: ("Código de las aplicaciones", "Application code"),
    4: ("Proveedores (en paralelo)", "Vendors (in parallel)"),
    5: ("Certificados (al final)", "Certificates (last)"),
    6: ("Rotación guiada de llaves, CA, almacenes y certificados (nunca automática)", "Guided rotation of keys, CAs, stores and certificates (never automatic)"),
}

T = {
    "es": {
        "titulo": "Plan de cambio", "intro": "Orden sugerido para atender los pendientes. Este plan no aplica nada: cada paso lo "
        "revisa y lo ejecuta una persona.", "vacio": "No hay arreglos pendientes: no hay nada que planear.",
        "fase": "Fase", "etapa": "Etapa", "rol": "Quién", "fecha": "Meta", "ver": "Ver el diff", "antes": "Probar antes",
        "despues": "Probar después", "deshacer": "Cómo deshacer", "avisos": "Avisos", "archivo": "Archivo", "reglas": "Reglas",
        "aplicar": "Aplicar (solo tras ver el diff y aprobarlo)", "paso": "Paso", "rotacion": "Rotación guiada (nunca automática)",
        "generado": "Generado el", "recarga": "Recarga tú el servicio; este plan y pqc-scan no recargan nada.",
    },
    "en": {
        "titulo": "Change plan", "intro": "Suggested order to handle the pending items. This plan applies nothing: each step is "
        "reviewed and run by a person.", "vacio": "There are no pending fixes: nothing to plan.",
        "fase": "Phase", "etapa": "Stage", "rol": "Owner", "fecha": "Target", "ver": "See the diff", "antes": "Test before",
        "despues": "Test after", "deshacer": "How to undo", "avisos": "Warnings", "archivo": "File", "reglas": "Rules",
        "aplicar": "Apply (only after seeing and approving the diff)", "paso": "Step", "rotacion": "Guided rotation (never automatic)",
        "generado": "Generated on", "recarga": "Reload the service yourself; neither this plan nor pqc-scan reloads anything.",
    },
}


def _t(es: str, en: str, idioma: str) -> str:
    return en if idioma == "en" else es


def _config(it: dict, idioma: str) -> dict | None:
    p = it["propuesta"]
    if it["estado"] not in ("pendiente", "a_mano") or p is None:
        return None
    n, arch, tipo = it["n"], it["archivo"], it["tipo"]
    cambios = " ".join(p.cambios)
    if it["estado"] == "a_mano" or (_VERSIONES.search(cambios) and not _GRUPOS.search(cambios)):
        fase = 2
    else:
        fase = 1
    base = f"pqc-scan arreglar pendientes"
    av: list[str] = []
    if tipo == "ssh":
        antes = [f"{base} --uno {n} --copia ./prueba  ({_t('valida con `sshd -t` si existe', 'validate with `sshd -t` if it exists', idioma)})",
                 f"pqc-scan arreglar ssh {_q(arch)} --copia ./prueba --verificar {_t('SERVIDOR-DE-PRUEBAS', 'TEST-SERVER', idioma)}:22"]
        despues = [f"pqc-scan red --ssh {_t('SERVIDOR', 'SERVER', idioma)}:22  ({_t('debe ofrecer mlkem768x25519-sha256', 'must offer mlkem768x25519-sha256', idioma)})"]
        av.append(_t(f"Llaves de host (guía, no se ejecuta nada): `pqc-scan arreglar ssh {_q(arch)} --llaves-host` (ssh-keygen -t ed25519, quitar HostKey RSA/DSA y avisar a los clientes del cambio de huella).",
                     f"Host keys (guide, nothing is run): `pqc-scan arreglar ssh {_q(arch)} --llaves-host` (ssh-keygen -t ed25519, remove RSA/DSA HostKey and tell clients about the fingerprint change).", idioma))
        rol, etapa = "infra", "S1"
    elif tipo == "ssh-cliente":
        antes = [f"{base} --uno {n} --copia ./prueba  ({_t('valida con `ssh -G` si existe; no abre conexiones', 'validate with `ssh -G` if it exists; it opens no connections', idioma)})",
                 _t("`ssh -G HOST` con la copia para ver lo que usará tu cliente: `ssh -F ./prueba/ssh_config -G HOST`",
                    "`ssh -G HOST` with the copy to see what your client will use: `ssh -F ./prueba/ssh_config -G HOST`", idioma)]
        despues = [_t("Entra a tus servidores desde otra terminal; `ssh -G HOST | grep -i kexalgorithms` debe mostrar mlkem768x25519-sha256 primero",
                      "Log in to your servers from another terminal; `ssh -G HOST | grep -i kexalgorithms` must show mlkem768x25519-sha256 first", idioma)]
        av.append(_t("Servidores viejos pueden dejar de conectar (solo diffie-hellman-group1/group14-sha1, solo ssh-rsa/ssh-dss, o llave RSA con SHA-1). Requiere cliente OpenSSH 9.9+.",
                     "Old servers may stop connecting (only diffie-hellman-group1/group14-sha1, only ssh-rsa/ssh-dss, or RSA key with SHA-1). Requires OpenSSH client 9.9+.", idioma))
        rol, etapa = "eng", "S1"
    elif tipo == "tomcat":
        antes = [f"{base} --uno {n} --copia ./prueba  ({_t('se comprueba que el XML siga bien formado', 'it checks that the XML is still well formed', idioma)})",
                 _t("Prueba la copia en un Tomcat de pruebas y revisa el arranque en catalina.out",
                    "Try the copy on a test Tomcat and check startup in catalina.out", idioma)]
        despues = [f"pqc-scan red {_t('SERVIDOR', 'SERVER', idioma)}:8443  ({_t('protocolos aceptados y grupo negociado', 'accepted protocols and negotiated group', idioma)})"]
        av.append(_t("Reinicia Tomcat tú. `groups` (X25519MLKEM768) exige Tomcat 9.0.110, 10.1.47 u 11.0.12 o más nuevo, y JDK 27 (JSSE) u OpenSSL 3.5+ (conector OpenSSL).",
                     "Restart Tomcat yourself. `groups` (X25519MLKEM768) needs Tomcat 9.0.110, 10.1.47 or 11.0.12 or newer, and JDK 27 (JSSE) or OpenSSL 3.5+ (OpenSSL connector).", idioma))
        rol, etapa = "infra", "S1"
    elif tipo in ("postgresql", "redis", "postfix", "dovecot", "mariadb", "java"):
        antes = [f"{base} --uno {n} --copia ./prueba",
                 _t("Prueba la copia en un servicio de pruebas con tus clientes (los que solo hablen TLS 1.0/1.1 dejarán de conectar)",
                    "Try the copy on a test service with your clients (those that only speak TLS 1.0/1.1 will stop connecting)", idioma)]
        despues = [_t(f"Vuelve a escanear: `pqc-scan codigo CARPETA`; las reglas {', '.join(it['reglas'])} ya no deben salir en {arch}",
                      f"Scan again: `pqc-scan codigo FOLDER`; rules {', '.join(it['reglas'])} must no longer appear in {arch}", idioma)]
        av.append(_t("Recarga o reinicia el servicio tú. Los grupos híbridos de este servicio están por confirmar: no se cambian solos.",
                     "Reload or restart the service yourself. Hybrid groups for this service are still to be confirmed: they are not changed automatically.", idioma))
        rol, etapa = "infra", "S1"
    elif tipo in ("deps-python", "deps-node", "deps-java", "deps-nuget", "deps-cargo"):   # R22.1, R23.4
        cmd = f"pqc-scan arreglar dependencias {_q(arch)}"
        if it["estado"] == "a_mano":
            antes = [_t(f"Solo guía: `{cmd}` muestra qué hacer y no cambia nada. Hazlo tú a mano.",
                        f"Guide only: `{cmd}` shows what to do and changes nothing. Do it by hand.", idioma)]
        else:
            antes = [f"{cmd} --copia ./prueba",
                     _t("Compila y corre las pruebas de tu proyecto con la copia (en tu CI)",
                        "Build and run your project's tests with the copy (in your CI)", idioma),
                     f"{cmd} --aplicar  ({_t('o', 'or', idioma)} {base} --aplicar {n})"]
        despues = [_t(f"Vuelve a escanear: `pqc-scan codigo CARPETA`; las reglas {', '.join(it['reglas'])} ya no deben salir en {arch} (salvo lo que sea guía)",
                      f"Scan again: `pqc-scan codigo FOLDER`; rules {', '.join(it['reglas'])} must no longer appear in {arch} (except guidance items)", idioma)]
        av.append(_t("pqc-scan no ejecuta pip, npm, mvn, gradle, dotnet ni cargo: instalar las versiones nuevas lo haces tú. Solo BouncyCastle jdk18on a 1.79, BouncyCastle.Cryptography a 2.5.0 y rustls a 0.23.22 tienen arreglo con fuente; lo demás es guía y no se cambia solo.",
                     "pqc-scan does not run pip, npm, mvn, gradle, dotnet or cargo: installing the new versions is up to you. Only BouncyCastle jdk18on to 1.79, BouncyCastle.Cryptography to 2.5.0 and rustls to 0.23.22 have a sourced fix; the rest is guidance and is never changed automatically.", idioma))
        rol, etapa = "eng", "S2"
        fase = 2
    elif tipo == "cpp":
        antes = [f"{base} --uno {n} --copia ./prueba",
                 _t("Compila y corre las pruebas de tu proyecto con la copia, con OpenSSL 3.5 disponible (en tu CI o en un contenedor de pruebas)",
                    "Build and run your project's tests with the copy, with OpenSSL 3.5 available (in your CI or a test container)", idioma)]
        despues = [_t(f"Vuelve a escanear: `pqc-scan codigo CARPETA`; la regla PQC-DEP-003 ya no debe salir en {arch}",
                      f"Scan again: `pqc-scan codigo FOLDER`; rule PQC-DEP-003 must no longer appear in {arch}", idioma)]
        av.append(_t("Subir OpenSSL a 3.5 puede romper la compilación. Versiones exactas, FetchContent y SHA quedan como guía: no se cambian solos.",
                     "Moving OpenSSL to 3.5 may break the build. Exact pins, FetchContent and SHAs stay as guidance: they are not changed automatically.", idioma))
        rol, etapa = "eng", "S2"
    elif tipo == "malla":
        antes = [f"{base} --uno {n} --copia ./prueba",
                 _t("Prueba la copia en un clúster o ambiente de pruebas con clientes TLS 1.3 y con uno viejo (TLS 1.2)",
                    "Try the copy in a test cluster or environment with TLS 1.3 clients and an old one (TLS 1.2)", idioma)]
        despues = [_t(f"Vuelve a escanear: `pqc-scan codigo CARPETA`; la regla PQC-MALLA-012 debe pasar a PQC-MALLA-013 en {arch}",
                      f"Scan again: `pqc-scan codigo FOLDER`; rule PQC-MALLA-012 must become PQC-MALLA-013 in {arch}", idioma)]
        av.append(_t("Solo cuenta con TLS 1.3. Istio: Gateway `ecdhCurves` desde 1.32.0; Consul: config entry `mesh` desde 2.1.0. Linkerd no tiene opción de TLS. La malla la aplicas tú.",
                     "Only counts with TLS 1.3. Istio: Gateway `ecdhCurves` since 1.32.0; Consul: `mesh` config entry since 2.1.0. Linkerd has no TLS option. You apply to the mesh yourself.", idioma))
        rol, etapa = "eng", "S2"
    elif tipo in ("strongswan", "openvpn"):
        antes = [f"{base} --uno {n} --copia ./prueba",
                 _t("Prueba la copia con una conexión de prueba contra el otro extremo (en un ambiente de pruebas)",
                    "Try the copy with a test connection against the other end (in a test environment)", idioma)]
        despues = [_t(f"Vuelve a escanear: `pqc-scan codigo CARPETA`; las reglas {', '.join(it['reglas'])} deben cambiar en {arch}",
                      f"Scan again: `pqc-scan codigo FOLDER`; rules {', '.join(it['reglas'])} must change in {arch}", idioma)]
        if tipo == "strongswan":
            av.append(_t("Requiere strongSwan 6.0 o más nuevo en AMBOS extremos (ML-KEM; con OpenSSL 3.5+ desde 6.0.2). ipsec.conf queda como guía (keX_ por confirmar). La propuesta clásica no se quita.",
                         "Needs strongSwan 6.0 or newer at BOTH ends (ML-KEM; with OpenSSL 3.5+ since 6.0.2). ipsec.conf stays as guidance (keX_ to be confirmed). The classical proposal is not removed.", idioma))
        else:
            av.append(_t("`tls-groups` con X25519MLKEM768 necesita OpenSSL 3.5+ en ambos extremos. Quitar BF-CBC/DES puede dejar fuera a extremos viejos. Reinicia tú OpenVPN.",
                         "`tls-groups` with X25519MLKEM768 needs OpenSSL 3.5+ at both ends. Removing BF-CBC/DES may lock out old peers. Restart OpenVPN yourself.", idioma))
        rol, etapa = "infra", "S1"
    elif tipo == "kubernetes":
        antes = [f"{base} --uno {n} --copia ./prueba",
                 f"kubectl apply --dry-run=server -f {_q(arch)}  ({_t('en un clúster de pruebas', 'on a test cluster', idioma)})"]
        despues = [f"pqc-scan red {_t('DOMINIO', 'DOMAIN', idioma)}:443  ({_t('debe negociar X25519MLKEM768', 'must negotiate X25519MLKEM768', idioma)})"]
        av.append(_t("Requiere una imagen del controlador ingress-nginx con OpenSSL 3.5+; si hay cert-manager, cambiar la llave del Certificate es decisión a mano.",
                     "Requires an ingress-nginx controller image with OpenSSL 3.5+; with cert-manager, changing the Certificate key is a manual decision.", idioma))
        rol, etapa = "infra", "S1"
    elif tipo == "kubeconfig":   # R25.7: solo guía; nunca se edita el kubeconfig
        antes = [f"{base} --uno {n}  ({_t('solo guía: no cambia nada', 'guide only: changes nothing', idioma)})",
                 _t("Respalda tu kubeconfig (trae credenciales: no lo compartas) y consigue la CA del cluster por un canal de confianza, no del mismo servidor sin comprobar su huella",
                    "Back up your kubeconfig (it holds credentials: do not share it) and get the cluster CA through a trusted channel, not from the same server without checking its fingerprint", idioma)]
        despues = [f"pqc-scan red --desde {_q(arch)}  ({_t('PQC-K8S-001 ya no debe salir', 'PQC-K8S-001 must no longer appear', idioma)})"]
        rol, etapa = "infra", "S1"
    elif tipo == "terraform-aws":
        antes = [f"{base} --uno {n} --copia ./prueba", _t('terraform plan  (revisa que solo cambie la `ssl_policy`)', 'terraform plan  (check that only the `ssl_policy` changes)', idioma)]
        despues = [f"pqc-scan red {_t('DOMINIO', 'DOMAIN', idioma)}:443  ({_t('debe negociar X25519MLKEM768', 'must negotiate X25519MLKEM768', idioma)})",
                   _t("terraform plan  (sin cambios pendientes)", "terraform plan  (no pending changes)", idioma)]
        av.append(_t("Cambiar la política puede cambiar la versión mínima de TLS y los cifrados: prueba antes con tus clientes viejos.",
                     "Changing the policy can change the minimum TLS version and ciphers: test with your older clients first.", idioma))
        rol, etapa = "infra", "S1"
    else:
        antes = [f"{base} --uno {n} --copia ./prueba  ({_t('valida con apachectl -t / haproxy -c si existen', 'validate with apachectl -t / haproxy -c if they exist', idioma)})",
                 f"pqc-scan arreglar tls {_q(arch)} --tipo {tipo} --copia ./prueba --verificar {_t('DOMINIO-DE-PRUEBAS', 'TEST-DOMAIN', idioma)}"]
        despues = [f"pqc-scan red {_t('DOMINIO', 'DOMAIN', idioma)}:443  ({_t('debe negociar X25519MLKEM768', 'must negotiate X25519MLKEM768', idioma)})"]
        av.append(_t("Requiere OpenSSL 3.5+ en el servidor; los clientes viejos siguen entrando con X25519/P-256.",
                     "Requires OpenSSL 3.5+ on the server; older clients keep connecting with X25519/P-256.", idioma))
        rol, etapa = "infra", "S1"
    if tipo == "kubeconfig":   # R25.7: solo guía; sin diff, sin deshacer, sin recarga, sin datos del archivo en el título
        return {"fase": fase, "archivo": arch, "reglas": it["reglas"], "ver": f"{base} --uno {n}", "aplicar": None,
                "titulo": _t("Kubeconfig sin verificar el certificado del cluster", "Kubeconfig that does not verify the cluster certificate", idioma),
                "ver_etiqueta": _t("Ver la guía", "See the guide", idioma), "sin_recarga": True,
                "antes": antes, "despues": despues,
                "deshacer": [_t("No cambia nada: no hay nada que deshacer (pqc-scan no edita tu kubeconfig). Si ya lo editaste, vuelve a poner tu respaldo.",
                                "Changes nothing: there is nothing to undo (pqc-scan does not edit your kubeconfig). If you already edited it, put your backup back.", idioma)],
                "rol": rol, "etapa": etapa, "avisos": [_msg(a, idioma) for a in p.avisos]}
    if fase == 2:
        av.append(_t("Subir la versión mínima de TLS deja fuera a clientes viejos: revisa quién se conecta antes de aplicar.",
                     "Raising the minimum TLS version locks out old clients: check who connects before applying.", idioma))
    if it["estado"] == "a_mano":
        av.append(_t("Requiere decidir a mano: no hay un cambio automático con fuente.",
                     "Needs a hand-picked policy: there is no sourced automatic change.", idioma))
    av += [x for x in (_msg(a, idioma) for a in p.avisos) if x not in av]
    return {"fase": fase, "archivo": arch, "reglas": it["reglas"], "ver": f"{base} --uno {n}",
            "aplicar": None if it["estado"] == "a_mano" else f"{base} --aplicar {n}",
            "antes": antes, "despues": despues, "deshacer": [f"{base} --deshacer {n}"],
            "rol": rol, "etapa": etapa, "avisos": av}


def _items_rotacion(res: dict, idioma: str) -> list[dict]:
    """R19.4: un paso por (archivo, familia) para KMS, PKI, almacenes y certificados, con los 4 pasos de rotación. Solo texto."""
    grupos: dict[tuple[str, str], list[str]] = {}
    for h in res.get("hallazgos", []):
        if h.get("nivel") not in ("rojo", "amarillo"):
            continue
        fam = _rot.familia_de(h.get("regla", ""))
        arch = h.get("archivo")
        if not fam or not arch:
            continue
        rs = grupos.setdefault((arch, fam), [])
        if h["regla"] not in rs:
            rs.append(h["regla"])
    salida = []
    for (arch, fam), reglas in grupos.items():
        rol, etapa = _rot.rol_etapa(fam)
        es_cert = fam in ("certificado", "almacen-venc", "almacen-llave", "almacen")
        salida.append({"fase": 6, "archivo": arch, "reglas": reglas,
                       "ver": f"pqc-scan arreglar certificado {_q(arch)}" if es_cert else f"pqc-scan codigo {_q(arch)}",
                       "aplicar": None, "rotacion": _rot.guia(fam, idioma),
                       "antes": [_t("Haz inventario de quién usa esta llave o CA (aplicaciones, servicios, alias) antes del paso 1.",
                                    "List who uses this key or CA (applications, services, aliases) before step 1.", idioma)],
                       "despues": [_t("Vuelve a escanear: `pqc-scan codigo CARPETA`; las reglas " + ", ".join(reglas) + f" deben cambiar en {arch}",
                                      "Scan again: `pqc-scan codigo FOLDER`; rules " + ", ".join(reglas) + f" must change in {arch}", idioma)],
                       "deshacer": [_t("No hay nada automático que deshacer: la llave o CA vieja sigue existiendo hasta el paso 4; si algo falla, vuelve a apuntar al viejo.",
                                       "There is nothing automatic to undo: the old key or CA still exists until step 4; if something fails, point back to the old one.", idioma)],
                       "rol": rol, "etapa": etapa, "avisos": [_rot.aviso_general(idioma)]})
    return salida


def _items_extra(res: dict, usados: set[str], idioma: str) -> list[dict]:
    salida: list[dict] = _items_rotacion(res, idioma)
    vistos: set[tuple] = set()
    hallazgos = [h for h in res.get("hallazgos", []) if h.get("nivel") in ("rojo", "amarillo")]
    for h in hallazgos:
        arch, linea, regla = h.get("archivo"), h.get("linea"), h.get("regla", "")
        if _rot.familia_de(regla):   # R19.4: ya tiene su paso de rotación guiada
            continue
        if h.get("categoria") == "proveedor" or regla.startswith("PQC-PROV"):
            clave = ("prov", h.get("algoritmo"))
            if clave in vistos:
                continue
            vistos.add(clave)
            salida.append({"fase": 4, "archivo": h.get("algoritmo") or "proveedor", "reglas": [regla],
                           "ver": "pqc-scan guia-proveedores --resultados RES.json", "aplicar": None,
                           "antes": ["pqc-scan correos --resultados RES.json  (" + _t("borradores: nunca se envían solos", "drafts: never sent automatically", idioma) + ")"],
                           "despues": [_t("Registra la respuesta con `pqc-scan seguimiento`", "Record the reply with `pqc-scan seguimiento`", idioma)],
                           "deshacer": [_t("No cambia nada en tus sistemas: no hay nada que deshacer.", "Changes nothing in your systems: nothing to undo.", idioma)],
                           "rol": "vendor", "etapa": "S3",
                           "avisos": [_t("Cambiar depende del proveedor: pídele su plan y su fecha.", "Migration depends on the vendor: ask for their plan and date.", idioma)]})
            continue
        if arch and arch in usados:
            continue
        if arch and (Path(arch).suffix.lower() in _CERT_EXT or h.get("categoria") == "certificado"):
            clave = ("cert", arch)
            if clave in vistos:
                continue
            vistos.add(clave)
            salida.append({"fase": 5, "archivo": arch, "reglas": [regla], "ver": f"pqc-scan arreglar certificado {_q(arch)}",
                           "aplicar": None,
                           "antes": [_t("Guarda una copia del certificado actual y de su cadena (no toques la llave privada).", "Keep a copy of the current certificate and chain (do not touch the private key).", idioma)],
                           "despues": [f"pqc-scan red {_t('DOMINIO', 'DOMAIN', idioma)}:443  ({_t('certificado nuevo y cadena', 'new certificate and chain', idioma)})"],
                           "deshacer": [_t("Vuelve a poner el certificado anterior que guardaste (pqc-scan no toca llaves ni certificados).", "Put back the previous certificate you saved (pqc-scan never touches keys or certificates).", idioma)],
                           "rol": "infra", "etapa": "S2",
                           "avisos": [_t("Se cambia al renovar, con el algoritmo que tu autoridad certificadora ya ofrezca.", "Change it at renewal, with the algorithm your certificate authority already offers.", idioma)]})
            continue
        if arch and linea and lenguaje_de(arch):
            clave = ("cod", arch, linea)
            if clave in vistos:
                continue
            vistos.add(clave)
            salida.append({"fase": 3, "archivo": f"{arch}:{linea}", "reglas": [regla],
                           "ver": f"pqc-scan arreglar codigo {_q(f'{arch}:{linea}')}", "aplicar": None,
                           "antes": [_t("Haz el cambio en una rama y corre las pruebas de tu proyecto.", "Make the change on a branch and run your project's tests.", idioma),
                                     f"pqc-scan arreglar codigo {_q(f'{arch}:{linea}')} --copia ./prueba"],
                           "despues": [_t("`pqc-scan codigo .` otra vez: el hallazgo debe desaparecer.", "Run `pqc-scan codigo .` again: the finding should disappear.", idioma)],
                           "deshacer": [_t("`arreglar codigo` solo sugiere y nunca escribe tu archivo: si ya hiciste el cambio, deshaz con git (`git revert` o `git checkout -- ARCHIVO`).", "`arreglar codigo` only suggests and never writes your file: if you already made the change, undo it with git (`git revert` or `git checkout -- FILE`).", idioma)],
                           "rol": "eng", "etapa": "S2",
                           "avisos": [_t("Deja el algoritmo en configuración para poder cambiarlo otra vez; ubica quién más usa esas llaves o firmas.", "Keep the algorithm configurable so it can be changed again; find who else uses those keys or signatures.", idioma)]})
            continue
        if not arch and h.get("objetivo"):
            clave = ("srv", h["objetivo"])
            if clave in vistos:
                continue
            vistos.add(clave)
            salida.append({"fase": 1, "archivo": h["objetivo"], "reglas": [regla], "ver": f"pqc-scan red {h['objetivo']}",
                           "aplicar": None,
                           "antes": [_t("Ubica el archivo de configuración de ese servidor y corre `pqc-scan arreglar tls ARCHIVO` sobre él.", "Find that server's configuration file and run `pqc-scan arreglar tls FILE` on it.", idioma)],
                           "despues": [f"pqc-scan red {h['objetivo']}"],
                           "deshacer": [_t("Cada arreglo de configuración tiene su `--deshacer` (ver los pasos de arriba).", "Each configuration fix has its own `--undo` (see the steps above).", idioma)],
                           "rol": "infra", "etapa": "S1",
                           "avisos": [_t("La configuración de este servidor no está en esta carpeta.", "This server's configuration is not in this folder.", idioma)]})
    return salida


def construir(res: dict, idioma: str = "es", hoy: str | None = None) -> dict:
    """Devuelve {"pasos": [...], "etapas": {...}} listo para escribir."""
    fecha = _dt.date.fromisoformat(hoy) if hoy else _dt.date.today()
    efectivo = _plan.plan_por_defecto(fecha)
    etapas = {e["id"]: e for e in efectivo["stages"]}
    items = _pend.reunir(res)
    usados = {it["archivo"] for it in items}
    pasos = [c for it in items if (c := _config(it, idioma))]
    pasos += _items_extra(res, usados, idioma)
    pasos.sort(key=lambda p: (p["fase"], p["archivo"]))
    for i, p in enumerate(pasos, 1):
        p["paso"] = i
        e = etapas[p["etapa"]]
        if idioma == "en":
            p["etapa_nombre"], p["rol_nombre"] = e["name"], _plan.ROLES[p["rol"]]
        else:
            p["etapa_nombre"], p["rol_nombre"] = _plan.TEXTO_ES[p["etapa"]][0], _plan.ROLES_ES[p["rol"]]
        p["meta"] = e["target_date"]
    return {"pasos": pasos, "fecha": fecha.isoformat(), "idioma": idioma}


def _q(x) -> str:
    """Un nombre de archivo del repo va entre comillas en los comandos para copiar (R19.47): `x; rm -rf ~` no se vuelve una orden."""
    return shlex.quote(str(x))


def a_markdown(d: dict) -> str:
    d = blindar_md(d)
    idioma = d["idioma"]
    L = T[idioma]
    l = [f"# {L['titulo']}", "", L["intro"], "", f"{L['generado']} {d['fecha']}.", ""]
    if not d["pasos"]:
        l += [L["vacio"], ""]
    fase_actual = None
    for p in d["pasos"]:
        if p["fase"] != fase_actual:
            fase_actual = p["fase"]
            l += [f"## {L['fase']} {fase_actual}: {FASES[fase_actual][1 if idioma == 'en' else 0]}", ""]
        l += [f"### {L['paso']} {p['paso']}: " + (p["titulo"] if p.get("titulo") else f"`{p['archivo']}`"), "",
              f"- **{L['etapa']}:** {p['etapa']} - {p['etapa_nombre']} ({L['fecha']}: {p['meta']})",
              f"- **{L['rol']}:** {p['rol_nombre']}",
              f"- **{L['reglas']}:** {', '.join(p['reglas'])}",
              f"- **{p.get('ver_etiqueta') or L['ver']}:** `{p['ver']}`"]
        if p["aplicar"]:
            l.append(f"- **{L['aplicar']}:** `{p['aplicar']}`")
        l.append(f"- **{L['antes']}:**")
        l += [f"  - {c}" for c in p["antes"]]
        if p.get("rotacion"):
            l.append(f"- **{L['rotacion']}:**")
            for r in p["rotacion"]:
                l.append(f"  - **{r['n']}. {r['titulo']}:** {r['texto']}")
                l += [f"    - `{e}`" for e in r["ejemplo"]]
        l.append(f"- **{L['despues']}:**")
        l += [f"  - {c}" for c in p["despues"]]
        l.append(f"- **{L['deshacer']}:**")
        l += [f"  - {c}" for c in p["deshacer"]]
        l.append(f"- **{L['avisos']}:**")
        l += [f"  - {a}" for a in p["avisos"]]
        if p["fase"] in (1, 2) and not p.get("sin_recarga"):
            l.append(f"  - {L['recarga']}")
        l.append("")
    l += ["---", aviso(idioma), ""]
    return "\n".join(l)


def texto(res: dict, idioma: str = "es", hoy: str | None = None) -> str:
    return a_markdown(construir(res, idioma, hoy))


def _main(args) -> int:
    res = _pend._cargar_resultado(args.resultados, args.historial)
    md = texto(res, args.idioma)
    if args.salida:
        Path(args.salida).write_text(md, encoding="utf-8")
        print(f"Plan escrito en {args.salida} (no se aplicó nada)." if args.idioma == "es"
              else f"Plan written to {args.salida} (nothing was applied).")
    else:
        print(md, end="")
    return 0


def registrar(asub) -> None:
    p = asub.add_parser("plan", help="Plan de cambio escrito (ES/EN) para todos los pendientes; no aplica nada",
                        description="Orden sugerido, comando para ver cada diff, qué probar antes y después, cómo deshacer, "
                                    "quién lo hace y en qué etapa cae. Solo escribe el plan.")
    p.add_argument("--resultados", metavar="RES.json", help="resultado de pqc-scan (JSON)")
    p.add_argument("--historial", default=".pqc/historial", help="carpeta del historial local (usa el último escaneo)")
    p.add_argument("--idioma", choices=("es", "en"), default="es")
    p.add_argument("--salida", metavar="PLAN-DE-CAMBIO.md", help="archivo Markdown; sin esto se imprime")
    p.set_defaults(ejecutar=_main)
