"""Subcomando `pqc-scan red`."""
from __future__ import annotations

import argparse
import os
import sys
import time

from ..cbom_version import agregar_opcion
from ..modelo import NIVELES, Hallazgo, Resultado
from . import alertas, cbom_red, renglones, certificados, desde, hist_dominio, inventario, nmap, permitidos, ssh, starttls, tls

AVISO_OBJETIVOS = 20      # arriba de esto hay que confirmar con --confirmar-objetivos
MAX_OBJETIVOS_DEFECTO = 50

DESCRIPCION = """Revisa TLS, certificados y SSH de servidores, de forma pasiva.

PRIVACIDAD: SOLO se conecta a los servidores que tú escribes aquí. Hace una
revisión pasiva por objetivo (una conexión normal y, si es TLS 1.3, una segunda
corta para la sonda ML-KEM híbrido) y nada más: sin terceros, sin estadísticas de uso ni rastreo,
sin barrido de puertos, sin autenticación ni envío de datos. Los resultados
se quedan en tu computadora. Con STARTTLS solo se manda EHLO/CAPABILITY y
STARTTLS (STLS en POP3), nunca contraseñas ni correo. En FTP solo `AUTH TLS` y
en RDP solo la petición de conexión X.224 que pide TLS: nunca usuario ni contraseña."""


def parsear_objetivo(texto: str, puerto_defecto: int) -> tuple[str, int]:
    t = texto.strip()
    for pref in ("https://", "http://", "ssh://"):
        if t.startswith(pref):
            t = t[len(pref):]
    t = t.split("/")[0]
    if t.startswith("["):  # IPv6 [::1]:443
        host, _, resto = t[1:].partition("]")
        return host, int(resto[1:]) if resto.startswith(":") else puerto_defecto
    if t.count(":") == 1:
        host, p = t.split(":")
        return host, int(p)
    return t, puerto_defecto


def registrar(sub) -> None:
    p = sub.add_parser("red", help="Revisa TLS, certificados y SSH de servidores (pasivo, solo los que tú escribes).",
                       description=DESCRIPCION, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("objetivos", nargs="*", metavar="HOST[:PUERTO]", help="servidores TLS (puerto 443 por defecto)")
    p.add_argument("--ssh", action="append", default=[], metavar="HOST[:PUERTO]", help="servidor SSH (puerto 22)")
    p.add_argument("--starttls", action="append", default=[], nargs=2, metavar=("PROTOCOLO", "HOST[:PUERTO]"),
                   help="TLS tras un arranque propio: PROTOCOLO es smtp (25), imap (143), pop3 (110), postgres (5432), mysql (3306), "
                        "ldap (389, StartTLS), ftp (21, AUTH TLS) o rdp (3389, escritorio remoto); LDAPS (636) y FTPS "
                        "implícito (990) van como HOST normal; ej. --starttls smtp mail.ejemplo.mx:587. Un HOST con "
                        "puerto 21 o 3389 se revisa solo como ftp o rdp")
    p.add_argument("--servicio", action="append", default=[], nargs=2, metavar=("TIPO", "HOST[:PUERTO]"),
                   help="TLS directo de un servicio: TIPO es mqtts (8883), amqps (5671), kafka (9093) o grpc (443, ofrece ALPN h2); "
                        "ej. --servicio mqtts broker.ejemplo.mx. Solo el saludo TLS: sin login ni mensajes del protocolo. "
                        "Los puertos 8883, 5671 y 9093 se revisan solos como mqtts, amqps y kafka")
    p.add_argument("--archivo-cert", action="append", default=[], metavar="ARCHIVO", help="certificado PEM/DER")
    p.add_argument("--anterior", metavar="RESULTADO.json", help="resultado previo para detectar algoritmos nuevos")
    p.add_argument("--json", metavar="SALIDA", help="guarda el resultado en JSON")
    p.add_argument("--falla-en", choices=("rojo", "amarillo"), default="rojo")
    p.add_argument("--falla-solo-alertas", action="store_true",
                   help="el código de salida solo mira las alertas rojas (útil en revisión diaria)")
    p.add_argument("--max-objetivos", type=int, default=MAX_OBJETIVOS_DEFECTO, metavar="N",
                   help=f"máximo de servidores por corrida (por defecto {MAX_OBJETIVOS_DEFECTO}); "
                        "súbelo solo si de verdad escribiste más")
    p.add_argument("--confirmar-objetivos", action="store_true",
                   help=f"necesario si escribes más de {AVISO_OBJETIVOS} servidores (evita escanear de más)")
    p.add_argument("--permitidos", metavar="ARCHIVO",
                   help="lista de TUS servidores, un host por línea (web.ejemplo.com, *.ejemplo.com para subdominios, una IP o "
                        "una red CIDR; # comentarios). Si la das, reemplaza a --confirmar-objetivos y RECHAZA, antes de conectar, "
                        "todo objetivo que no esté en la lista (se compara con el nombre tal como lo escribiste, sin resolver DNS); "
                        "siguen el máximo (--max-objetivos), la pausa y el tiempo de espera. Archivo ausente, ilegible o vacío: "
                        "error y no se escanea nada. Con --desde no aplica (no se conecta a nadie): avisa y solo marca en pantalla "
                        "los servidores del inventario que no están en la lista")
    p.add_argument("--versiones", action="store_true",
                   help="enumera qué versiones TLS (1.0, 1.1, 1.2, 1.3) acepta cada servidor TLS/STARTTLS: "
                        "4 conexiones cortas más por objetivo (una por versión), solo a los que escribes. "
                        "Si acepta 1.0 o 1.1 sale rojo aunque tu cliente negocie 1.3. Si tu OpenSSL no puede "
                        "probar una versión dice 'no se pudo comprobar'")
    p.add_argument("--lista", metavar="ARCHIVO",
                   help="inventario de TU empresa: archivo con una línea por objetivo, 'host[:puerto] "
                        "[tls|ssh|smtp|imap|pop3|postgres|mysql|ldap|ldaps|ftp|ftps|rdp|mqtts|amqps|kafka|grpc|dominio]' (# comentarios). Si hay más de 1 exige "
                        "--confirmar-objetivos; va uno por uno con pausa (--pausa) y timeout de 3 s. También acepta un CSV "
                        "con columnas host, puerto, tipo y grupo (opcionales las tres últimas); al final resume por grupo")
    p.add_argument("--desde-nmap", metavar="SALIDA.xml",
                   help="objetivos a partir de un escaneo nmap (`nmap -oX`) que TÚ ya hiciste de tu red: toma los puertos "
                        "abiertos con servicio TLS, SSH, correo, base de datos, LDAP, FTP, RDP o mensajería reconocible. "
                        "NUNCA corre nmap ni se conecta para armar la lista. Va como --lista: pausa, timeout de 3 s, "
                        "--confirmar-objetivos y --max-objetivos; se puede juntar con --lista")
    p.add_argument("--desde", action="append", default=[], metavar="ARCHIVO",
                   help="arma la lista de servidores SIN escribirla a mano y SIN conectarse a nada: lee un inventario de Ansible "
                        "(INI o YAML), tu ~/.ssh/config (Host/HostName/Port; sin comodines) o tu known_hosts (los nombres "
                        "hasheados |1| se cuentan pero no se pueden nombrar) o un kubeconfig (~/.kube/config: servidores de "
                        "clusters[].cluster.server y, sin red, los certificados de certificate-authority y "
                        "client-certificate (con -data o con ruta; la ruta solo si queda dentro de --raiz) y avisa de insecure-skip-tls-verify: true; NUNCA lee ni muestra client-key, client-key-data, tokens ni contraseñas) y escribe un CSV con el formato de --lista "
                        "(ver --salida-lista) para que lo revises. También da hallazgos sin red: tipos de llave de host de "
                        "known_hosts y HostKeyAlgorithms/KexAlgorithms de ssh_config. Se puede repetir; no se junta con "
                        "otros objetivos: después corre `red --lista lista-red.csv --confirmar-objetivos`")
    p.add_argument("--salida-lista", metavar="SALIDA.csv", default="lista-red.csv",
                   help="con --desde: dónde escribir el CSV (por defecto lista-red.csv; no sobrescribe un archivo que ya exista "
                        "salvo con --sobrescribir)")
    p.add_argument("--sobrescribir", action="store_true", help="con --desde: permite reemplazar el CSV de --salida-lista")
    p.add_argument("--raiz", metavar="CARPETA",
                   help="con --desde sobre un kubeconfig: única carpeta de la que se leen certificados por ruta "
                        "(certificate-authority, client-certificate). Por defecto, la carpeta del kubeconfig; úsala si tu CA "
                        "está en otra (p. ej. --raiz ~ para ~/.minikube). Nada fuera de esa carpeta se lee (tampoco por "
                        "enlaces simbólicos) y nunca se leen las llaves privadas")
    p.add_argument("--reanudar", nargs="?", const=inventario.DIR_AVANCE, metavar="CARPETA",
                   help="con --lista: guarda el avance en tu computadora (por defecto "
                        f"{inventario.DIR_AVANCE}/, solo servidores, niveles y hallazgos resumidos) y, si la corrida se cortó, "
                        "sigue donde se quedó sin repetir los ya revisados. Al terminar borra el avance. "
                        "Úsalo desde la primera corrida")
    p.add_argument("--pausa", type=float, default=None, metavar="SEG",
                   help="segundos de pausa entre objetivos (1.0 con --lista; 0 sin ella)")
    p.add_argument("--historial", nargs="?", const=hist_dominio.DEFECTO, metavar="CARPETA",
                   help="guarda cada objetivo en tu computadora y lo compara con su revisión anterior "
                        f"(por defecto {hist_dominio.DEFECTO})")
    p.add_argument("--cbom", metavar="SALIDA.cdx.json",
                   help="guarda un CBOM de red en CycloneDX (1.7 por defecto; servicios, protocolos, grupos, llaves)")
    agregar_opcion(p)
    p.add_argument("--timeout", type=float, default=None, help="segundos por conexión (5; con --lista 3)")
    p.set_defaults(ejecutar=ejecutar)


def _ejecutar_desde(args) -> Resultado:
    """`--desde`: solo lee archivos locales; no abre ninguna conexión."""
    otros = (args.objetivos or args.ssh or args.archivo_cert or args.starttls or args.servicio
             or getattr(args, "lista", None) or getattr(args, "desde_nmap", None) or getattr(args, "reanudar", None))
    if otros:
        raise ValueError("--desde solo arma la lista y no se conecta: no se junta con otros objetivos ni con --lista. "
                         "Revisa el CSV y después corre `pqc-scan red --lista lista-red.csv --confirmar-objetivos`.")
    destino = args.salida_lista
    if os.path.exists(destino) and not args.sobrescribir:
        raise ValueError(f"{destino} ya existe; usa otro nombre con --salida-lista o --sobrescribir para reemplazarlo.")
    try:
        lecturas = [desde.leer(r, raiz=getattr(args, "raiz", None)) for r in args.desde]
    except desde.DesdeInvalido as e:
        raise ValueError(str(e)) from None
    objs = desde.unir(lecturas)
    if getattr(args, "permitidos", None):
        print("Aviso: --permitidos no aplica con --desde: no se conecta a ningún servidor.", file=sys.stderr)
        try:
            lista = permitidos.cargar(args.permitidos)
        except permitidos.PermitidosInvalido as e:
            raise ValueError(str(e)) from None
        # Solo comparación de texto (nunca DNS) y solo en pantalla: no cambia hallazgos, CSV ni JSON.
        fuera = sorted({o.host for o in objs if not lista.permite(o.host)})
        if fuera:
            print(f"Aviso: {len(fuera)} servidor(es) del inventario no están en la lista de permitidos: "
                  f"{', '.join(fuera)}.", file=sys.stderr)
    hallazgos: list[Hallazgo] = []
    for lec in lecturas:
        for a in lec.avisos:
            print(f"Aviso: {a}", file=sys.stderr)
        extra = (f", {lec.hashed} nombres hasheados (no se pueden nombrar)" if lec.hashed else "") \
            + (f", {lec.saltados} saltados (comodines, plantillas o conexiones que no son SSH)" if lec.saltados else "")
        print(f"{lec.ruta}: leído como {lec.formato}: {len(lec.objetivos)} servidores{extra}.", file=sys.stderr)
        hallazgos += lec.hallazgos
    if objs:
        with open(destino, "w", encoding="utf-8", newline="") as f:
            f.write(desde.a_csv(objs))
        print(f"Lista de {len(objs)} servidores (tipo ssh) escrita en {destino}. Revísala y quita lo que no sea tuyo; "
              f"no se conectó a nadie. Para revisarlos: pqc-scan red --lista {destino} --confirmar-objetivos", file=sys.stderr)
    else:
        print("No se escribió ninguna lista: los archivos no traen servidores con nombre.", file=sys.stderr)
    return Resultado(tipo="red", objetivo=", ".join(args.desde), hallazgos=hallazgos)


def ejecutar(args) -> Resultado | int:
    _t0 = time.monotonic()
    if getattr(args, "desde", None):
        return _ejecutar_desde(args)
    archivo_lista = getattr(args, "lista", None)
    nmap_xml = getattr(args, "desde_nmap", None)
    lista = archivo_lista or nmap_xml          # modo inventario (pausa, timeout corto, confirmación, resumen por grupo)
    if getattr(args, "reanudar", None) and not lista:
        raise ValueError("--reanudar solo sirve con --lista o --desde-nmap")
    if not (args.objetivos or args.ssh or args.archivo_cert or args.starttls or args.servicio or lista):
        raise ValueError("indica al menos un HOST, --ssh, --starttls, --servicio, --lista, --desde-nmap o --archivo-cert")
    lista_permitidos = None
    if getattr(args, "permitidos", None):
        try:
            lista_permitidos = permitidos.cargar(args.permitidos)
        except permitidos.PermitidosInvalido as e:
            raise ValueError(str(e)) from None
    for proto, _ in args.starttls:
        if proto not in starttls.PROTOCOLOS:
            raise ValueError(f"--starttls: protocolo '{proto}' no soportado (usa {', '.join(starttls.PROTOCOLOS)})")
    objs: list[inventario.Objetivo] = []
    for t in args.objetivos:
        host, puerto = parsear_objetivo(t, 443)
        tipo = inventario.tipo_por_puerto(puerto)
        if tipo != "tls":
            print(f"Nota: {host}:{puerto} se revisa como {tipo} por su puerto.", file=sys.stderr)
        objs.append(inventario.Objetivo(tipo, host, puerto))
    for proto, t in args.starttls:
        objs.append(inventario.Objetivo(proto, *parsear_objetivo(t, starttls.PUERTOS[proto])))
    for tipo, t in args.servicio:
        if tipo not in inventario.SERVICIOS:
            raise ValueError(f"--servicio: tipo '{tipo}' no soportado (usa {', '.join(inventario.SERVICIOS)})")
        objs.append(inventario.Objetivo(tipo, *parsear_objetivo(t, inventario.PUERTOS[tipo])))
    for t in args.ssh:
        objs.append(inventario.Objetivo("ssh", *parsear_objetivo(t, 22)))
    if archivo_lista:
        objs += [o for o in inventario.leer_lista(archivo_lista) if o not in objs]
    if nmap_xml:
        try:
            de_nmap, notas = nmap.leer(nmap_xml)
        except nmap.NmapInvalido as e:
            raise ValueError(str(e)) from None
        if not de_nmap:
            raise ValueError(f"{nmap_xml}: no hay puertos abiertos con un servicio que se pueda revisar "
                             f"({notas['hosts']} hosts, {notas['abiertos']} puertos abiertos, {notas['sin_reconocer']} sin reconocer)")
        print(f"nmap: {len(de_nmap)} objetivos de {notas['hosts']} hosts ({notas['sin_reconocer']} de {notas['abiertos']} puertos "
              "abiertos no se reconocieron o no usan TLS y se saltan). No se corrió nmap.", file=sys.stderr)
        objs += [o for o in de_nmap if o not in objs]
    if lista_permitidos is not None:
        try:
            permitidos.verificar(lista_permitidos, [o.host for o in objs])
        except permitidos.PermitidosInvalido as e:
            raise ValueError(str(e)) from None
    n = len(objs)  # los archivos no usan la red
    if n > args.max_objetivos:
        raise ValueError(f"escribiste {n} servidores y el máximo es {args.max_objetivos}. "
                         "Si es a propósito, sube el límite con --max-objetivos.")
    if lista_permitidos is None and lista and n > 1 and not args.confirmar_objetivos:
        raise ValueError(f"la lista tiene {n} objetivos. El escáner solo debe revisar servidores propios y solo "
                         "se conecta a los que escribiste; si son correctos, repite con --confirmar-objetivos.")
    if lista_permitidos is None and n > AVISO_OBJETIVOS and not args.confirmar_objetivos:
        raise ValueError(f"escribiste {n} servidores (más de {AVISO_OBJETIVOS}). El escáner solo se conecta a los "
                         "que tú escribes; si son correctos, repite el comando con --confirmar-objetivos.")
    pausa = args.pausa if args.pausa is not None else (inventario.PAUSA_DEFECTO if lista else 0.0)
    timeout = args.timeout if args.timeout is not None else (inventario.TIMEOUT_LISTA if lista else 5.0)
    if lista:
        print(inventario.AVISO, file=sys.stderr)
    print(f"Conexiones: hasta {n} servidor(es); a cada uno que acepte un grupo postcuántico se le hacen hasta {len(tls.GRUPOS_SONDEO) + 1} "
          f"saludos cortos más (uno por grupo y uno con solo X25519 para saber si acepta clientes solo clásicos, con la misma "
          f"pausa de {pausa:g} s y un tope de tiempo).", file=sys.stderr)
    hallazgos: list[Hallazgo] = []
    nombres: list[str] = []
    por_objetivo: list[tuple[inventario.Objetivo, list[Hallazgo]]] = []
    reanudar = getattr(args, "reanudar", None)
    arch_avance = inventario.archivo_avance(lista, reanudar) if reanudar else None
    previos = inventario.cargar_avance(arch_avance, args.versiones) if arch_avance else {}
    n_previos = sum(1 for o in objs if (o.tipo, o.host, o.puerto) in previos)
    if n_previos:
        print(f"Reanudando: {n_previos} de {n} objetivos ya estaban revisados; sigo con los {n - n_previos} que faltan.",
              file=sys.stderr)
    hechos: list[tuple[inventario.Objetivo, list[Hallazgo]]] = []
    hubo_red = False
    try:
        for o in objs:
            nombres.append(o.etiqueta)
            previo = previos.get((o.tipo, o.host, o.puerto))
            if previo is not None:
                hs = previo                                   # ya revisado en una corrida anterior: no se vuelve a conectar
            else:
                if hubo_red:
                    inventario.pausar(pausa)
                hubo_red = True
                hs = inventario.escanear_objetivo(o, timeout, versiones=args.versiones, pausa=pausa)
                if args.historial:
                    _, alt = hist_dominio.registrar_y_comparar(Resultado("red", o.etiqueta, hs), o.etiqueta, args.historial)
                    hs = hs + alt
            if o.grupo:
                for h in hs:
                    h.evidencia["grupo"] = o.grupo
            hechos.append((o, hs))
            if arch_avance and previo is None:
                inventario.guardar_avance(arch_avance, hechos, args.versiones)
            por_objetivo.append((o, hs))
            hallazgos += hs
    except KeyboardInterrupt:
        if arch_avance:
            print(f"\nSe cortó la revisión. Llevas {len(hechos)} de {n}; repite el mismo comando con --reanudar para seguir.",
                  file=sys.stderr)
            return 130
        raise
    if arch_avance:
        try:
            os.remove(arch_avance)                            # terminó completo: no queda nada guardado
        except OSError:
            pass
    if lista and any(o.grupo for o, _ in por_objetivo):
        inventario.imprimir_grupos(inventario.resumen_grupos(por_objetivo))
    for ruta in args.archivo_cert:
        nombres.append(ruta)
        try:
            hallazgos += certificados.analizar_archivo(ruta)
        except (OSError, ValueError) as e:
            hallazgos.append(Hallazgo(
                regla="PQC-CERT-000", nivel="amarillo", categoria="certificado", algoritmo="ilegible",
                explicacion_es=f"No se pudo leer {ruta}: {e}", arreglo_es="Revisa que sea un PEM o DER válido.",
                explicacion_en=f"Could not read {ruta}: {e}", arreglo_en="Check it is a valid PEM or DER file.",
                archivo=ruta, objetivo=ruta))
    hallazgos += alertas.alertas_vencimiento(hallazgos)
    if args.anterior:
        hallazgos += alertas.alertas_nuevos(hallazgos, alertas.cargar_anterior(args.anterior))
    res = Resultado(tipo="red", objetivo=", ".join(nombres), hallazgos=hallazgos, duracion_s=time.monotonic() - _t0)
    res.servidores = renglones.por_servidor(por_objetivo)      # R35 #9: renglón de intercambio y de certificado por servidor
    if res.servidores and not args.falla_solo_alertas:
        renglones.imprimir(res.servidores, getattr(args, "_idioma", "es"), sys.stderr)
    if getattr(args, "cbom", None):
        cbom_red.escribir(cbom_red.cbom_red(res, por_objetivo, getattr(args, "version_cbom", None)), args.cbom)

    if args.falla_solo_alertas:
        from ..cli import _imprimir
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                f.write(res.a_json())
        _imprimir(res)
        umbral = NIVELES.index(args.falla_en)
        return int(any(h.categoria == "alerta" and NIVELES.index(h.nivel) >= umbral for h in hallazgos))
    return res
