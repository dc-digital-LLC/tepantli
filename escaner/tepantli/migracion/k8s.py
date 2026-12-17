"""Propuestas para Kubernetes: Ingress de ingress-nginx y cert-manager Certificate.

- ConfigMap de ingress-nginx: `ssl-protocols` (con versiones viejas) -> `TLSv1.2 TLSv1.3` y
  `ssl-ecdh-curve` sin híbrido -> `X25519MLKEM768:X25519:prime256v1` (requiere OpenSSL 3.5+ en la imagen del controlador).
- cert-manager `Certificate` (`privateKey.algorithm` / `size`): SOLO GUÍA. Cambiar la llave reemite el certificado,
  así que nunca se aplica solo (el estado es "a mano").

Se edita el texto línea por línea (sin biblioteca YAML): se conservan comentarios, orden, sangría, comillas y LF/CRLF.
R14.3 (fuente en project docs): `ssl-protocols` y `ssl-ecdh-curve` son claves del ConfigMap del controlador, NO anotaciones de
Ingress; con el prefijo `nginx.ingress.kubernetes.io/` solo se avisa, no se edita. Aquí no se escribe ni se aplica nada: eso lo hace `aplicar.py`.
"""
from __future__ import annotations

import re

from .tls import GRUPOS, MARCA, PQ, VIEJAS, Propuesta, _partir

PROTOCOLOS = "TLSv1.2 TLSv1.3"
_RE = re.compile(r"^(\s*(?:-\s*)?[\"']?(?:nginx\.ingress\.kubernetes\.io/)?(ssl-protocols|ssl-ecdh-curve)[\"']?\s*:\s*)"
                 r"([\"']?)([^\"'\n#]*?)([\"']?)(\s*(?:#.*)?)$", re.I)
_RE_PRIVADA = re.compile(r"^(\s*)privateKey\s*:\s*$")


def _indent(l: str) -> int:
    return len(l) - len(l.lstrip())


def _guia_cert_manager(lineas: list[str]) -> list[str]:
    """Líneas `algorithm`/`size` de cada `privateKey` en recursos cert-manager (solo para avisar)."""
    notas: list[str] = []
    for i, l in enumerate(lineas):
        c = _partir(l)[0]
        if not _RE_PRIVADA.match(c):
            continue
        base = _indent(c)
        alg = tam = None
        for j in range(i + 1, len(lineas)):
            c2 = _partir(lineas[j])[0]
            if not c2.strip():
                continue
            if _indent(c2) <= base:
                break
            m = re.match(r"^\s*algorithm\s*:\s*[\"']?(\w+)[\"']?", c2)
            if m:
                alg = m.group(1)
            m = re.match(r"^\s*size\s*:\s*[\"']?(\d+)[\"']?", c2)
            if m:
                tam = m.group(1)
        if alg:
            notas.append(f"línea {i + 1}: privateKey.algorithm={alg}" + (f", size={tam}" if tam else ""))
    return notas


def proponer_kubernetes(texto: str) -> Propuesta:
    p = Propuesta("kubernetes", texto, texto)
    lineas = texto.splitlines(keepends=True)
    en_anotacion: list[str] = []
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        if c.lstrip().startswith("#"):
            continue
        m = _RE.match(c)
        if not m:
            continue
        clave, valor = m.group(2).lower(), m.group(4)
        if "nginx.ingress.kubernetes.io/" in m.group(1).lower():
            # R14.3: la documentación de ingress-nginx NO lista `ssl-protocols` ni `ssl-ecdh-curve` como anotaciones
            # (solo `ssl-ciphers` y `ssl-prefer-server-ciphers`): son claves del ConfigMap del controlador. No se edita.
            toks = {t.lower() for t in re.split(r"[\s,]+", valor) if t}
            if (clave == "ssl-protocols" and toks & VIEJAS) or (clave == "ssl-ecdh-curve" and PQ not in valor.lower()):
                en_anotacion.append(f"línea {i + 1}: {clave}")
            continue
        if clave == "ssl-protocols":
            toks = [t for t in re.split(r"[\s,]+", valor) if t]
            if not ({t.lower() for t in toks} & VIEJAS):
                continue
            nuevo = PROTOCOLOS
        else:
            if PQ in valor.lower():
                continue
            nuevo = GRUPOS
        lineas[i] = f"{m.group(1)}{m.group(3)}{nuevo}{m.group(5)}{m.group(6)}{s}"
        p.cambios.append(f"{clave}: «{valor}» → «{nuevo}»")
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("X25519MLKEM768 requiere que el controlador ingress-nginx use una imagen con OpenSSL 3.5+. "
                        "Los clientes viejos siguen entrando con X25519/P-256.")
        p.avisos.append("Estos campos son del ConfigMap del controlador ingress-nginx (confirmado en su documentación, configmap.md). "
                        "Valida con `kubectl apply --dry-run=server -f ARCHIVO`; el cambio afecta a TODOS los Ingress del controlador.")
    if en_anotacion:
        p.avisos.append("No se edita: " + "; ".join(en_anotacion) + ". La documentación de ingress-nginx no lista `ssl-protocols` ni "
                        "`ssl-ecdh-curve` como anotaciones de Ingress (solo `ssl-ciphers` y `ssl-prefer-server-ciphers`): son campos del "
                        "ConfigMap del controlador (`data:`). Pásalos ahí con tu ConfigMap y vuelve a correr `arreglar`.")
        if not p.hay_cambios:
            p.a_mano = True
    if "cert-manager.io" in texto:
        notas = _guia_cert_manager(lineas)
        if notas:
            p.a_mano = not p.hay_cambios
            p.avisos.append("cert-manager (solo guía, NO se aplica solo): " + "; ".join(notas) + ". Cambiar `privateKey.algorithm` "
                            "o `size` cambia la llave: cert-manager emite un certificado nuevo y, según `rotationPolicy`, rota la llave. "
                            "Hazlo a mano en una ventana de cambio, con respaldo del Secret y probando los clientes. Qué algoritmo "
                            "postcuántico acepta tu autoridad certificadora y desde qué versión de cert-manager: por confirmar.")
    return p


def proponer_kubeconfig(texto: str = "") -> Propuesta:
    """R25.7: `PQC-K8S-001` (kubeconfig con `insecure-skip-tls-verify: true`): SOLO GUÍA, nunca se edita el archivo.

    No se lee `texto`: un kubeconfig trae tokens y llaves, y la guía no los necesita. Los nombres de cluster, rutas y servidores salen
    de archivos no confiables: la guía usa marcadores fijos (NOMBRE_DEL_CLUSTER), nunca esos valores. Los campos (`insecure-skip-tls-verify`,
    `certificate-authority`, `certificate-authority-data`, `tls-server-name`) están confirmados en client-go (`tools/clientcmd/api/v1/types.go`,
    ver the pending-items list 48); el comando `kubectl config set-cluster` NO se pudo confirmar, por eso no se sugiere."""
    p = Propuesta("kubeconfig", "", "", a_mano=True)
    p.avisos.append("Solo guía: pqc-scan no edita tu kubeconfig. En el cluster NOMBRE_DEL_CLUSTER quita `insecure-skip-tls-verify: true` "
                    "(con eso, kubectl no comprueba quién responde y alguien en medio podría hacerse pasar por tu cluster).")
    p.avisos.append("Pon en su lugar la CA del cluster: `certificate-authority` (ruta a un archivo .crt/.pem) o `certificate-authority-data` "
                    "(el mismo certificado en base64). Consigue esa CA por un canal de confianza (tu proveedor del cluster, tu equipo de TI o el "
                    "repositorio de tu empresa) y NO la bajes del mismo servidor sin comprobar su huella SHA-256 por otro medio: si la tomas "
                    "sin comprobar, aceptas lo que el servidor te diga.")
    p.avisos.append("Si el certificado del cluster no está emitido para el nombre o la dirección de `server`, usa `tls-server-name` con el "
                    "nombre que sí trae el certificado, en vez de apagar la verificación.")
    p.avisos.append("No dejes `insecure-skip-tls-verify` junto con la CA: quítalo. Los nombres exactos de `kubectl config set-cluster` "
                    "están por confirmar, así que no se sugiere ningún comando: edita el kubeconfig con tu editor o con el flujo de tu empresa.")
    p.avisos.append("Después prueba con una orden de solo lectura (por ejemplo `kubectl get ns`) y vuelve a escanear con "
                    "`pqc-scan red --desde TU-KUBECONFIG`: PQC-K8S-001 ya no debe salir. Respalda el archivo antes y no lo compartas: trae credenciales.")
    return p
