"""Arreglos de malla de servicios (R20.3): Istio y Consul Connect. Edición mínima de texto, línea por línea.

Fuentes (project docs, R20.3; repos oficiales clonados en solo lectura):
- istio/api `mesh/v1alpha1/config.proto` (`MeshConfig.TLSConfig`: `ecdh_curves`, `cipher_suites`, `min_protocol_version`; "Mesh mTLS does not
  respect ECDH curves") y `networking/v1alpha3/gateway.proto` (`ServerTLSSettings.ecdh_curves`); istio/istio `releasenotes/notes/`:
  `gateway-ecdh-curves.yaml` (Gateway `ecdhCurves`, ya en el tag 1.32.0, no en 1.31.0) y `pqc.yaml` (`COMPLIANCE_POLICY=pqc`, en el tag 1.27.0, no en 1.26.0).
- hashicorp/consul `agent/structs/config_entry_mesh.go` (`ECDHCurves` / `ecdh_curves` de `TLS.Incoming` y `TLS.Outgoing`; valores válidos
  `X25519MLKEM768`, `X25519`, `P-256`, `P-384`, `P-521`); el campo está en el tag v2.1.0 y no en v2.0.4 ni en v1.22.7.
- Linkerd (linkerd/linkerd2): el proxy NO tiene opción de versión de TLS, cifrados ni grupos (`pkg/k8s/labels.go`: ninguna anotación
  `config.linkerd.io` de TLS): no hay nada que arreglar; solo guía.

Qué hace: en una lista EXPLÍCITA `ecdhCurves` / `ecdh_curves` / `ECDHCurves` (Istio `meshConfig.tlsDefaults`, `Gateway`, Consul `mesh`) sin
híbrido ML-KEM, ANTEPONE `X25519MLKEM768` y deja las curvas clásicas de respaldo. Solo listas en una línea (`[a, b]`) o en bloque YAML (`- a`);
las demás quedan como guía. No toca `meshMTLS` (Istio no respeta sus curvas). Se conservan comentarios, orden y LF/CRLF. Idempotente.
Lo demás (`maxProtocolVersion`, cifrados, `COMPLIANCE_POLICY`) es guía. Nada se escribe aquí.
"""
from __future__ import annotations

import re

from .tls import Propuesta, _partir

HIBRIDO = "X25519MLKEM768"
_CLAVE = re.compile(r"^(\s*)(-\s+)?([\"']?)(ecdhCurves|ecdh_curves|ECDHCurves)\3(\s*[:=]\s*)(.*)$", re.I)
_PQ = re.compile(r"X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM", re.I)


def es_malla(texto: str, nombre: str = "") -> bool:
    n = nombre.lower().rsplit("/", 1)[-1]
    if not (n.endswith((".yaml", ".yml", ".hcl", ".json", ".txt")) or "." not in n):
        return False
    return bool(re.search(r"^\s*[\"']?(?:ecdhCurves|ecdh_curves|ECDHCurves)[\"']?\s*[:=]", texto, re.M | re.I)
                and re.search(r"istio|meshConfig|tlsDefaults|consul|^\s*[\"']?kind[\"']?\s*[:=]\s*[\"']?mesh\b", texto, re.I | re.M))


def _bajo_meshmtls(lineas: list[str], i: int, sangria: int) -> bool:
    for j in range(i - 1, -1, -1):
        c = _partir(lineas[j])[0]
        if not c.strip() or c.lstrip().startswith("#"):
            continue
        if len(c) - len(c.lstrip()) < sangria:
            return bool(re.match(r"^\s*meshMTLS\s*:", c))
    return False


def proponer_malla(texto: str) -> Propuesta:
    p = Propuesta("malla", texto, texto)
    lineas = texto.splitlines(keepends=True)
    insertar: list[tuple[int, str]] = []   # (índice donde insertar, línea nueva)
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        if c.lstrip().startswith("#"):
            continue
        m = _CLAVE.match(c)
        if not m:
            continue
        sang, guion, q, clave, sep, valor = m.groups()
        n_sang = len(sang) + (len(guion) if guion else 0)
        if _bajo_meshmtls(lineas, i, len(sang)):
            p.avisos.append(f"línea {i + 1}: está bajo `meshMTLS`: Istio no respeta `ecdhCurves` ahí; no se cambia.")
            continue
        v = valor.strip()
        comentario = ""
        if "#" in v:
            v, comentario = v.split("#", 1)
            v, comentario = v.rstrip(), "  #" + comentario
        if v.startswith("[") and v.endswith("]"):
            items = [x.strip() for x in v[1:-1].split(",") if x.strip()]
            if not items or any(_PQ.search(x) for x in items):
                continue
            qi = items[0][:1] if items[0][:1] in "\"'" else ""
            nuevo = f"[{qi}{HIBRIDO}{qi}, " + ", ".join(items) + "]"
            lineas[i] = f"{sang}{guion or ''}{q}{clave}{q}{sep}{nuevo}{comentario}{s}"
            p.cambios.append(f"{clave} (línea {i + 1}): «{v}» → «{nuevo}»")
        elif not v:
            j = i + 1
            bloque: list[tuple[int, str, str]] = []   # (índice, sangría, valor)
            while j < len(lineas):
                cj = _partir(lineas[j])[0]
                if not cj.strip():
                    j += 1
                    continue
                mj = re.match(r"^(\s*)-\s+(.*?)\s*(?:#.*)?$", cj)
                if not mj or len(mj.group(1)) < n_sang:
                    break
                bloque.append((j, mj.group(1), mj.group(2)))
                j += 1
            if not bloque:
                continue
            if any(_PQ.search(x[2]) for x in bloque):
                continue
            ini, sg, primero = bloque[0]
            qi = primero[:1] if primero[:1] in "\"'" else ""
            insertar.append((ini, f"{sg}- {qi}{HIBRIDO}{qi}" + (_partir(lineas[ini])[1] or "\n")))
            p.cambios.append(f"{clave} (línea {i + 1}): se agrega «{HIBRIDO}» al inicio de la lista")
        else:
            p.avisos.append(f"línea {i + 1}: `{clave}` no es una lista de una línea ni un bloque YAML: agrégale `{HIBRIDO}` al inicio a mano.")
    for ini, nueva in sorted(insertar, reverse=True):
        lineas.insert(ini, nueva)
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("`X25519MLKEM768` va primero y las curvas clásicas se quedan como respaldo. Solo cuenta si se negocia TLS 1.3: "
                        "Istio acepta `ecdhCurves` de un Gateway desde 1.32.0 (en `meshConfig.tlsDefaults` solo para tráfico que no es ISTIO_MUTUAL) y "
                        "Consul lo acepta en el config entry `mesh` desde 2.1.0. La versión mínima de Envoy que reconoce el nombre: por confirmar.")
        p.avisos.append("No aplico nada en tu malla: en Istio, `istioctl`/`kubectl apply` los haces tú; en Consul, `consul config write` lo haces tú.")
    p.avisos.append("Guía (no se cambia): con Istio 1.27 o más nuevo, `COMPLIANCE_POLICY=pqc` en pilot (y en ztunnel si usas ambient) exige TLS 1.3 y "
                    "`X25519MLKEM768`; un `maxProtocolVersion` o `TLSMaxVersion` de TLS 1.2 o menos impide el híbrido.")
    p.avisos.append("Linkerd: el proxy no tiene ninguna opción para elegir versión de TLS, cifrados ni grupos; no hay nada que cambiar en un manifiesto de Linkerd.")
    return p
