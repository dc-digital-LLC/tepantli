"""`pqc-scan cbom --unir A.cdx.json B.cdx.json ... --salida empresa.cdx.json`: un solo CBOM de la empresa (R9.6).

Junta los CBOM de código, red, captura y reporte-eua (y SBOM CycloneDX) en un inventario sin duplicados:
- activos iguales (mismo algoritmo y parámetro, mismo protocolo y versión, mismo certificado, misma librería)
  se unen en uno solo, con la huella (SHA-256) de su identidad como criterio;
- ningún `bom-ref` se repite; las referencias entre activos (cryptoRefArray, algorithmRef, dependencias...)
  se reescriben a los nuevos `bom-ref`;
- de cada activo se conserva de dónde viene (`pqc-scan:origen` en properties) y sus ocurrencias (archivo y línea);
- la metadata es de la empresa y no lleva datos personales (ni usuario, ni equipo, ni rutas);
- se valida contra el esquema oficial CycloneDX (1.7 o 1.6, el de la salida) si `jsonschema` está instalado.
Todo es local, solo biblioteca estándar (jsonschema es opcional). No manda nada a ninguna parte.
"""
from __future__ import annotations

import copy
from ..seguro import cargar_json_tope
import datetime as _dt
import hashlib
import json
import os
import pathlib
import uuid

from .. import recursos as _recursos
from ..cbom_campos import adaptar
from ..cbom_version import agregar_opcion, validar_version
from ..modelo import VERSION as _VERSION
from . import version_reglas as _vr

ORIGEN = "pqc-scan:origen"
NOMBRE_EMPRESA = "Inventario criptográfico de la empresa"
_SIN_RUTA = {"name", "description", "value", "text", "content", "location"}
DIR_ESQUEMA = _recursos.paquete("cyclonedx")   # viaja dentro del paquete (importlib.resources)


def _huella(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def clave(c: dict) -> str:
    """Huella de la identidad de un componente: lo que lo hace «el mismo activo» aunque venga de otra herramienta."""
    cp = c.get("cryptoProperties") or {}
    tipo = cp.get("assetType")
    nombre = str(c.get("name", "")).strip().lower()
    if tipo == "algorithm":
        a = cp.get("algorithmProperties") or {}
        ident = ["algorithm", nombre, a.get("primitive"), a.get("parameterSetIdentifier")]
    elif tipo == "protocol":
        p = cp.get("protocolProperties") or {}
        ident = ["protocol", p.get("type"), p.get("version"), nombre]
    elif tipo == "certificate":
        p = cp.get("certificateProperties") or {}
        ident = ["certificate", p.get("subjectName") or nombre, p.get("issuerName"), p.get("notValidAfter")]
    elif tipo == "related-crypto-material":
        p = cp.get("relatedCryptoMaterialProperties") or {}
        ident = ["material", nombre, p.get("type"), p.get("size")]
    elif c.get("purl"):
        ident = ["pkg", c["purl"]]
    else:
        ident = [c.get("type"), tipo, nombre, c.get("version")]
    return _huella(ident)


def _recorrer(valor, mapa: dict[str, str], llave: str = ""):
    """Reescribe cada cadena igual a un `bom-ref` viejo (salvo en campos de texto libre)."""
    if isinstance(valor, str):
        return mapa.get(valor, valor) if llave not in _SIN_RUTA else valor
    if isinstance(valor, list):
        return [_recorrer(v, mapa, llave) for v in valor]
    if isinstance(valor, dict):
        return {k: _recorrer(v, mapa, k) for k, v in valor.items()}
    return valor


def _sumar_props(destino: dict, props: list[dict]) -> None:
    vistos = {(p.get("name"), p.get("value")) for p in destino.setdefault("properties", [])}
    for p in props or []:
        k = (p.get("name"), p.get("value"))
        if k not in vistos:
            destino["properties"].append(dict(p))
            vistos.add(k)


def _sumar_lista(destino: list, nuevos: list) -> None:
    for x in nuevos or []:
        if x not in destino:
            destino.append(x)


def _unir_en(base: dict, c: dict) -> None:
    oc = c.get("evidence", {}).get("occurrences")
    if oc:
        _sumar_lista(base.setdefault("evidence", {}).setdefault("occurrences", []), oc)
    _sumar_props(base, c.get("properties", []))
    for campo in ("cryptoRefArray", "relatedCryptographicAssets", "cipherSuites"):
        arr = ((c.get("cryptoProperties") or {}).get("protocolProperties") or {}).get(campo)
        if arr:
            _sumar_lista(base["cryptoProperties"]["protocolProperties"].setdefault(campo, []), arr)


def _ref_libre(ref: str, usados: set[str], k: str) -> str:
    if ref and ref not in usados:
        return ref
    base = f"{ref or 'componente'}-{k[:8]}"
    n, cand = 2, base
    while cand in usados:
        cand, n = f"{base}-{n}", n + 1
    return cand


def unir(docs: list[tuple[str, dict]], nombre: str = NOMBRE_EMPRESA, version: str | None = None) -> dict:
    """`docs`: lista de (origen, CBOM). Devuelve el CBOM unido de la empresa."""
    componentes: dict[str, dict] = {}        # huella -> componente final
    refs_usadas: set[str] = set()
    servicios: dict[str, dict] = {}
    dependencias: dict[str, set[str]] = {}
    marcas: list[str] = []
    for origen, doc in docs:
        if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
            raise ValueError(f"«{origen}» no es un CBOM/SBOM CycloneDX (JSON).")
        if doc.get("metadata", {}).get("timestamp"):
            marcas.append(str(doc["metadata"]["timestamp"]))
        mapa: dict[str, str] = {}
        # 1) a cada componente del documento le toca un bom-ref final (el del activo igual, o uno nuevo y único)
        previos = []
        for c in doc.get("components", []):
            k = clave(c)
            final = componentes.get(k)
            if final is None:
                ref = _ref_libre(c.get("bom-ref", ""), refs_usadas, k)
                refs_usadas.add(ref)
                final = {"_k": k, "_ref": ref}
                componentes[k] = final
                nuevo = True
            else:
                nuevo = False
            if c.get("bom-ref"):
                mapa[c["bom-ref"]] = final["_ref"]
            previos.append((c, final, nuevo))
        for s in doc.get("services", []):
            if s.get("bom-ref"):
                mapa.setdefault(s["bom-ref"], s["bom-ref"])
        # 2) se reescriben las referencias y se funde cada componente
        for c, final, nuevo in previos:
            c2 = _recorrer(copy.deepcopy(c), mapa)
            c2.pop("components", None)           # los anidados se aplanan abajo
            if nuevo:
                c2["bom-ref"] = final["_ref"]
                final.update(c2)
            else:
                _unir_en(final, c2)
            _sumar_props(final, [{"name": ORIGEN, "value": origen}])
            for hijo in c.get("components", []) or []:
                hk = clave(hijo)
                if hk not in componentes:
                    h2 = _recorrer(copy.deepcopy(hijo), mapa)
                    h2.pop("components", None)
                    h2["bom-ref"] = _ref_libre(h2.get("bom-ref", ""), refs_usadas, hk)
                    refs_usadas.add(h2["bom-ref"])
                    h2.update({"_k": hk, "_ref": h2["bom-ref"]})
                    componentes[hk] = h2
                _sumar_props(componentes[hk], [{"name": ORIGEN, "value": origen}])
        for s in doc.get("services", []):
            s2 = _recorrer(copy.deepcopy(s), mapa)
            k = _huella([s2.get("name"), sorted(s2.get("endpoints", []))])
            if k not in servicios:
                ref = _ref_libre(s2.get("bom-ref", ""), refs_usadas, k)
                refs_usadas.add(ref)
                if s2.get("bom-ref") or ref:
                    s2["bom-ref"] = ref
                servicios[k] = s2
            else:
                _sumar_props(servicios[k], s2.get("properties", []))
            _sumar_props(servicios[k], [{"name": ORIGEN, "value": origen}])
        for d in doc.get("dependencies", []):
            ref = mapa.get(d.get("ref"), d.get("ref"))
            dependencias.setdefault(ref, set()).update(mapa.get(x, x) for x in d.get("dependsOn", []))
    finales = []
    for c in sorted(componentes.values(), key=lambda c: c["_ref"]):
        c = {k: v for k, v in c.items() if not k.startswith("_")}
        finales.append(c)
    conocidas = {c["bom-ref"] for c in finales} | {s["bom-ref"] for s in servicios.values() if s.get("bom-ref")}
    deps = [{"ref": r, "dependsOn": sorted(x for x in ds if x in conocidas)} for r, ds in sorted(dependencias.items())
            if r in conocidas]
    semilla = _huella([sorted(componentes), sorted(servicios), nombre])
    fecha = max(marcas) if marcas else _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    out = {
        "bomFormat": "CycloneDX", "specVersion": validar_version(version),
        "serialNumber": f"urn:uuid:{uuid.UUID(semilla[:32])}", "version": 1,
        "metadata": {
            "timestamp": fecha,
            "tools": {"components": [{"type": "application", "name": "pqc-scan", "version": _VERSION}]},
            "component": {"type": "application", "bom-ref": "empresa", "name": nombre},
            "properties": [{"name": "pqc-scan:fuentes", "value": str(len(docs))}, _vr.propiedad()],
        },
        "components": finales,
    }
    if servicios:
        out["services"] = sorted(servicios.values(), key=lambda s: s.get("bom-ref", ""))
    if deps:
        out["dependencies"] = deps
    return adaptar(out, validar_version(version))


# --- Validación contra el esquema oficial ---------------------------------------------------------------
def validar(doc: dict, version: str | None = None) -> str:
    """Valida contra el esquema CycloneDX de `version` (por defecto la `specVersion` del documento, o 1.7). Devuelve «ok» o «omitida: motivo»; si es inválido, lanza ValueError."""
    try:
        import jsonschema
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT7
    except ImportError:
        return "omitida: falta jsonschema (opcional)"
    version = validar_version(version or doc.get("specVersion"))
    principal = f"bom-{version}.schema.json"
    archivos = (principal, "spdx.schema.json", "jsf-0.82.schema.json") + (("cryptography-defs.schema.json",) if version == "1.7" else ())
    if not (DIR_ESQUEMA / principal).is_file():
        return "omitida: no está el esquema oficial en esta instalación"
    cargados = {n: json.loads((DIR_ESQUEMA / n).read_text(encoding="utf-8"))
                for n in archivos}
    registro = Registry()
    for n, esquema in cargados.items():
        r = Resource.from_contents(esquema, default_specification=DRAFT7)
        registro = registro.with_resource(esquema["$id"], r).with_resource(n, r)
    errores = sorted(jsonschema.Draft7Validator(cargados[principal], registry=registro).iter_errors(doc),
                     key=lambda e: list(e.path))
    if errores:
        det = "; ".join(f"{'/'.join(map(str, e.absolute_path))}: {e.message[:120]}" for e in errores[:5])
        raise ValueError(f"El CBOM unido no cumple el esquema CycloneDX {version}: {det}")
    return "ok"


def referencias_validas(doc: dict) -> list[str]:
    """Problemas de referencias: bom-ref repetidos o dependencias hacia refs que no existen (lista vacía = bien)."""
    refs = [c["bom-ref"] for c in doc.get("components", []) if c.get("bom-ref")]
    refs += [s["bom-ref"] for s in doc.get("services", []) if s.get("bom-ref")]
    problemas = [f"bom-ref repetido: {r}" for r in sorted({r for r in refs if refs.count(r) > 1})]
    conocidas = set(refs)
    for c in doc.get("components", []):
        cp = c.get("cryptoProperties") or {}
        for ref in (((cp.get("protocolProperties") or {}).get("cryptoRefArray")) or []):
            if ref not in conocidas:
                problemas.append(f"cryptoRefArray apunta a un ref que no existe: {ref}")
        for sub_ in cp.values():
            if isinstance(sub_, dict):
                for rel in sub_.get("relatedCryptographicAssets") or []:
                    if rel.get("ref") not in conocidas:
                        problemas.append(f"relatedCryptographicAssets apunta a un ref que no existe: {rel.get('ref')}")
        for campo in ("algorithmRef", "subjectPublicKeyRef", "signatureAlgorithmRef"):
            for sub in cp.values():
                if isinstance(sub, dict) and isinstance(sub.get(campo), str) and sub[campo] not in conocidas:
                    problemas.append(f"{campo} apunta a un ref que no existe: {sub[campo]}")
    for d in doc.get("dependencies", []):
        for r in [d.get("ref")] + list(d.get("dependsOn", [])):
            if r not in conocidas:
                problemas.append(f"dependencia hacia un ref que no existe: {r}")
    return problemas


def leer(ruta: str) -> tuple[str, dict]:
    return os.path.basename(ruta), cargar_json_tope(ruta)


def unir_archivos(rutas: list[str], salida: str, nombre: str = NOMBRE_EMPRESA, validar_esquema: bool = True,
                  version: str | None = None) -> tuple[dict, str]:
    doc = unir([leer(r) for r in rutas], nombre, version)
    estado = validar(doc, version) if validar_esquema else "omitida: --sin-validar"
    pathlib.Path(salida).parent.mkdir(parents=True, exist_ok=True)
    with open(salida, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    return doc, estado


def ejecutar(args) -> int:
    if not args.unir:
        raise ValueError("Falta --unir A.cdx.json B.cdx.json ... (los CBOM o SBOM CycloneDX que quiere juntar).")
    doc, estado = unir_archivos(args.unir, args.salida, args.nombre, not args.sin_validar,
                                 getattr(args, "version_cbom", None))
    print(f"CBOM de la empresa escrito en {args.salida}: {len(doc['components'])} activos de {len(args.unir)} archivos. "
          f"Validación contra el esquema CycloneDX {doc['specVersion']}: {estado}. No se mandó a ningún lado.")
    return 0


def registrar(sub) -> None:
    p = sub.add_parser("cbom", help="Junta varios CBOM/SBOM CycloneDX en un solo inventario de la empresa (sin duplicados)")
    p.add_argument("--unir", nargs="+", metavar="ARCHIVO.cdx.json", help="CBOM de código, red, captura, reporte-eua o SBOM")
    p.add_argument("--salida", default="empresa.cdx.json", help="archivo de salida (por defecto empresa.cdx.json)")
    p.add_argument("--nombre", default=NOMBRE_EMPRESA, help="nombre del inventario en la metadata (sin datos personales)")
    p.add_argument("--sin-validar", action="store_true", help="no validar contra el esquema oficial")
    agregar_opcion(p)
    p.set_defaults(ejecutar=ejecutar)
