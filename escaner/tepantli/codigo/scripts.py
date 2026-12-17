"""Reglas de scripts y cuadernos (PQC-SCR-*): generación de llaves en Bash/sh, PowerShell, Makefile,
Dockerfile (`RUN`), SQL (pgcrypto) y cuadernos Jupyter `.ipynb`.

Solo lee texto, sin red. Los comentarios no marcan. Un comando partido en varias líneas (`\\`, `` ` `` o `^`)
se lee como uno solo y se reporta en su primera línea. Cuando una regla PQC-SCR-* explica una línea, las
reglas genéricas de llaves (RSA/ECC/DSA) no vuelven a marcarla; los hashes (SHA-1/MD5) siguen con las genéricas.

Cuadernos: solo se leen las celdas de código (`cell_type: code`). Las salidas (`outputs`) se ignoran
por completo y nunca se copian al reporte. Cada hallazgo trae `celda` (1, 2, ...) y `linea_en_celda`;
`linea` es la línea del archivo `.ipynb`.

Los nombres de opciones salen del conocimiento del agente, sin fuente web esta ronda: quedan "por
confirmar" en the pending-items list §21.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from .. import semaforo_uso as _S
from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR

T: dict[str, tuple[str, str, str, str]] = {
    "RSA_GEN": (
        "Este script genera una llave RSA{tam}: RSA lo rompe una computadora cuántica, y una llave que se crea hoy puede seguir en uso (o firmar cosas) muchos años.",
        "Si es para pruebas, bórrala al terminar. Si es de verdad, usa al menos 3072 bits mientras tanto y anota el cambio a ML-DSA (firmas) o ML-KEM (cifrado) cuando tu herramienta lo ofrezca.",
        "This script generates an RSA key{tam}: a quantum computer breaks RSA, and a key created today may stay in use (or sign things) for many years.",
        "If it is for tests, delete it afterwards. If it is real, use at least 3072 bits for now and plan the move to ML-DSA (signatures) or ML-KEM (encryption) when your tool offers it.",
    ),
    "EC_GEN": (
        "Este script genera una llave de curva elíptica ({v}): las curvas elípticas las rompe una computadora cuántica, y una llave que se crea hoy puede seguir en uso muchos años.",
        "Si es para pruebas, bórrala al terminar. Si es de verdad, anota el cambio a ML-DSA (firmas) o ML-KEM (cifrado) cuando tu herramienta lo ofrezca.",
        "This script generates an elliptic-curve key ({v}): a quantum computer breaks elliptic curves, and a key created today may stay in use for many years.",
        "If it is for tests, delete it afterwards. If it is real, plan the move to ML-DSA (signatures) or ML-KEM (encryption) when your tool offers it.",
    ),
    "SSH_RSA": (
        "`ssh-keygen -t rsa`{tam} crea una llave SSH RSA: la rompe una computadora cuántica, y con menos de 3072 bits queda corta frente a lo que se pide hoy (sin `-b`, OpenSSH usa 3072 bits).",
        "Genera una llave Ed25519 (`ssh-keygen -t ed25519`) para el uso diario y activa el intercambio de llaves híbrido en el servidor SSH. Las versiones recientes de OpenSSH (desde la 10.6) ya ofrecen un tipo híbrido con ML-DSA (`ssh-keygen -t mldsa44-ed25519`): pruébalo donde tus clientes y servidores lo soporten. Si necesitas RSA por compatibilidad, usa `-b 3072` o más.",
        "`ssh-keygen -t rsa`{tam} creates an RSA SSH key: a quantum computer breaks it, and with fewer than 3072 bits it is short for what is asked today (without `-b`, OpenSSH uses 3072 bits).",
        "Generate an Ed25519 key (`ssh-keygen -t ed25519`) for everyday use and turn on hybrid key exchange on the SSH server. Recent OpenSSH versions (from 10.6) already offer a hybrid ML-DSA type (`ssh-keygen -t mldsa44-ed25519`): try it where your clients and servers support it. If you need RSA for compatibility, use `-b 3072` or more.",
    ),
    "SSH_DSA": (
        "`ssh-keygen -t dsa` crea una llave DSA: algoritmo obsoleto que OpenSSH ya quitó de `ssh-keygen` (en las versiones recientes el comando falla), y además lo rompe una computadora cuántica.",
        "Cámbiala por Ed25519 (`ssh-keygen -t ed25519`) y retira la llave DSA de `authorized_keys`.",
        "`ssh-keygen -t dsa` creates a DSA key: an obsolete algorithm that OpenSSH has already removed from `ssh-keygen` (the command fails on recent versions), and a quantum computer also breaks it.",
        "Replace it with Ed25519 (`ssh-keygen -t ed25519`) and remove the DSA key from `authorized_keys`.",
    ),
    "SSH_EC": (
        "`ssh-keygen -t {v}` crea una llave SSH de curva elíptica: la rompe una computadora cuántica.",
        "Para el uso diario Ed25519 es la opción clásica actual; activa el intercambio de llaves híbrido en el servidor SSH y prueba el tipo híbrido con ML-DSA (`mldsa44-ed25519`, OpenSSH 10.6 o más) donde tus clientes y servidores lo soporten.",
        "`ssh-keygen -t {v}` creates an elliptic-curve SSH key: a quantum computer breaks it.",
        "For everyday use Ed25519 is the current classical option; turn on hybrid key exchange on the SSH server and try the hybrid ML-DSA type (`mldsa44-ed25519`, OpenSSH 10.6 or later) where your clients and servers support it.",
    ),
    "SSH_PQ": (
        "`ssh-keygen -t {v}` crea una llave SSH híbrida con ML-DSA. Bien hecho.",
        "Nada que cambiar; confirma que tus clientes y servidores SSH la aceptan (OpenSSH 10.6 o más).",
        "`ssh-keygen -t {v}` creates a hybrid SSH key with ML-DSA. Well done.",
        "Nothing to change; confirm your SSH clients and servers accept it (OpenSSH 10.6 or later).",
    ),
    "SQL_SAL_DEBIL": (
        "`gen_salt('{v}')` de pgcrypto prepara contraseñas con un método viejo ({v}): se pueden adivinar muy rápido con una tarjeta gráfica.",
        "Usa `gen_salt('bf', 12)` (bcrypt) o, mejor, guarda las contraseñas con Argon2 desde tu aplicación, y vuelve a calcular las que ya existen cuando cada persona entre.",
        "pgcrypto's `gen_salt('{v}')` prepares passwords with an old method ({v}): they can be guessed very fast with a graphics card.",
        "Use `gen_salt('bf', 12)` (bcrypt) or, better, store passwords with Argon2 from your application, and re-hash existing ones as each person signs in.",
    ),
    "SQL_DIGEST": (
        "`digest(..., '{v}')` de pgcrypto usa {n}: un hash roto o débil; si es para contraseñas, firmas o integridad, no sirve.",
        "Usa `'sha256'` o más para integridad; para contraseñas usa `crypt(..., gen_salt('bf', 12))`. Si es solo una huella para buscar o de-duplicar, déjalo y anótalo.",
        "pgcrypto's `digest(..., '{v}')` uses {n}: a broken or weak hash; for passwords, signatures or integrity it is not suitable.",
        "Use `'sha256'` or stronger for integrity; for passwords use `crypt(..., gen_salt('bf', 12))`. If it is only a fingerprint for lookup or de-duplication, leave it and note it.",
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- líneas lógicas
_SHELL_EXT = (".sh", ".bash", ".zsh", ".ksh", ".mk", ".ps1", ".psm1", ".bat", ".cmd")


def tipo_script(rel: str) -> Optional[str]:
    n = rel.lower().rsplit("/", 1)[-1]
    if n.endswith((".ps1", ".psm1")):
        return "ps"
    if n.endswith((".bat", ".cmd")):
        return "bat"
    if n.endswith(_SHELL_EXT) or n in ("makefile", "gnumakefile", "justfile", "taskfile") or n.startswith("makefile.") \
            or n == "dockerfile" or n.startswith("dockerfile.") or n.endswith(".dockerfile") or n == "containerfile":
        return "sh"
    if n.endswith(".sql"):
        return "sql"
    return None


def sin_comentarios(texto: str, tipo: str) -> list[str]:
    if tipo == "bat":
        return ["" if re.match(r"^\s*(?:rem\b|::)", l, re.I) else l for l in texto.splitlines()]
    if tipo == "ps":
        texto = re.sub(r"<#.*?#>", lambda m: "\n" * m.group(0).count("\n"), texto, flags=re.S)
    if tipo == "sql":
        texto = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), texto, flags=re.S)
        return [re.sub(r"--.*$", "", l) for l in texto.splitlines()]
    return limpiar_comentarios(texto, "hash")


def _logicas(lineas: list[str], tipo: str) -> list[tuple[int, str, list[str]]]:
    """(línea inicial, texto, líneas físicas) con las continuaciones unidas."""
    cont = {"sh": "\\", "ps": "`", "bat": "^"}.get(tipo)
    salida: list[tuple[int, str, list[str]]] = []
    i = 0
    while i < len(lineas):
        l = lineas[i]
        if not l.strip():
            i += 1
            continue
        num, partes = i + 1, [l.rstrip()]
        while cont and partes[-1].endswith(cont) and i + 1 < len(lineas):
            partes[-1] = partes[-1][:-1]
            i += 1
            partes.append(lineas[i].strip())
        salida.append((num, " ".join(p.strip() for p in partes), list(lineas[num - 1:i + 1])))
        i += 1
    return salida


# --------------------------------------------------------------------------- scripts
_SEG = r"[^|;&\n]*"
_GENRSA = re.compile(r"\bopenssl(?:\.exe)?\s+genrsa\b(" + _SEG + ")", re.I)
_REQ_RSA = re.compile(r"\bopenssl(?:\.exe)?\s+req\b" + _SEG + r"-newkey\s+['\"]?rsa(?::(\d+))?", re.I)
_GENPKEY_RSA = re.compile(r"\bopenssl(?:\.exe)?\s+genpkey\b" + _SEG + r"-algorithm\s+['\"]?RSA\b(" + _SEG + ")", re.I)
_ECPARAM = re.compile(r"\bopenssl(?:\.exe)?\s+ecparam\b(" + _SEG + ")", re.I)
_REQ_EC = re.compile(r"\bopenssl(?:\.exe)?\s+req\b" + _SEG + r"-newkey\s+['\"]?(ec|ed25519|ed448)\b", re.I)
_GENPKEY_EC = re.compile(r"\bopenssl(?:\.exe)?\s+genpkey\b" + _SEG + r"-algorithm\s+['\"]?(EC|ED25519|ED448|X25519|X448)\b", re.I)
_SSHKEYGEN = re.compile(r"\bssh-keygen(?:\.exe)?\b(" + _SEG + ")", re.I)


def _bits(resto: str) -> Optional[int]:
    m = re.findall(r"(?:^|\s)(\d{3,5})(?=\s|$)", resto)
    if m:
        return int(m[-1])
    m2 = re.search(r"rsa_keygen_bits\s*:\s*(\d+)", resto, re.I)
    return _entero(m2.group(1)) if m2 else None


def _entero(s: str) -> Optional[int]:
    """R41 (F41-02): `rsa:` con miles de dígitos daba ValueError de `int()` y tumbaba el escaneo de todo el repo."""
    return int(s) if len(s) <= 9 else None


def _tam(bits: Optional[int]) -> tuple[str, str]:
    return (f" de {bits} bits", f" of {bits} bits") if bits else ("", "")


def _script(logicas: list[tuple[int, str, list[str]]], s: _Salida, cub: set[int]) -> None:
    for num0, t, fisicas in logicas:
        num = num0
        hecho: set[str] = set()

        def rsa(bits: Optional[int], formato: str) -> None:
            if "rsa" in hecho or (bits and bits < 2048):
                return  # llave corta: la regla genérica PQC-RSA-002 ya lo dice (y es más grave)
            hecho.add("rsa")
            tam_es, tam_en = _tam(bits)
            x = _t("RSA_GEN", tam=tam_es)
            x["explicacion_en"] = T["RSA_GEN"][2].format(tam=tam_en)
            alg = f"RSA-{bits}" if bits else "RSA"
            extra = {"tamano": bits} if bits else {}
            s.add(num, "PQC-SCR-001", _S.nivel(_S.DESCONOCIDO), alg, "RSA", "pke", x, formato, **extra)
            cub.update(range(num0, num0 + len(fisicas)))

        def ec(v: str, formato: str) -> None:
            if "ec" in hecho:
                return
            hecho.add("ec")
            s.add(num, "PQC-SCR-002", _S.nivel(_S.DESCONOCIDO), "Curva elíptica", "ECC", "signature", _t("EC_GEN", v=v), formato)
            cub.update(range(num0, num0 + len(fisicas)))

        for m in _GENRSA.finditer(t):
            rsa(_bits(m.group(1)), "openssl")
        for m in _REQ_RSA.finditer(t):
            rsa(_entero(m.group(1)) if m.group(1) else None, "openssl")
        for m in _GENPKEY_RSA.finditer(t):
            rsa(_bits(m.group(1)), "openssl")
        for m in _ECPARAM.finditer(t):
            nombre = re.search(r"-name\s+(\S+)", m.group(1))
            ec(nombre.group(1) if nombre else "ecparam", "openssl")
        for m in _REQ_EC.finditer(t):
            ec(m.group(1), "openssl")
        for m in _GENPKEY_EC.finditer(t):
            ec(m.group(1), "openssl")
        for m in _SSHKEYGEN.finditer(t):
            r = m.group(1)
            pq = re.search(r"-t\s+['\"]?(mldsa44-ed25519|mldsa87-p384)\b", r, re.I)
            if pq:
                s.add(num, "PQC-SCR-006", "verde", pq.group(1).lower(), "PQ", "signature", _t("SSH_PQ", v=pq.group(1).lower()),
                      "ssh-keygen")
                cub.update(range(num0, num0 + len(fisicas)))
                continue
            tp = re.search(r"-t\s+['\"]?(rsa|dsa|ecdsa|ed25519)(-sk)?\b", r, re.I)
            if not tp:
                continue
            tipo = tp.group(1).lower() + (tp.group(2) or "").lower()
            if tipo == "rsa":
                b = re.search(r"-b\s+['\"]?(\d+)", r)
                bits = int(b.group(1)) if b else None
                if bits and bits < 2048:
                    continue  # llave corta: PQC-RSA-002 (genérica)
                tam_es, tam_en = _tam(bits)
                x = _t("SSH_RSA", tam=(" -b " + str(bits)) if bits else "")
                s.add(num, "PQC-SCR-003", _S.nivel(_S.FIRMA, bits=bits),  # llave SSH: firma (O-074)
                      f"RSA-{bits}" if bits else "RSA", "RSA", "signature", x, "ssh-keygen",
                      **({"tamano": bits} if bits else {}))
            elif tipo == "dsa":
                s.add(num, "PQC-SCR-004", "rojo", "DSA", "DSA", "signature", _t("SSH_DSA"), "ssh-keygen")
            else:
                s.add(num, "PQC-SCR-005", _S.nivel(_S.FIRMA), tipo.upper() if tipo.startswith("ecdsa") else "Ed25519", "ECC",
                      "signature", _t("SSH_EC", v=tipo), "ssh-keygen")
            cub.update(range(num0, num0 + len(fisicas)))


# --------------------------------------------------------------------------- SQL
_GEN_SALT = re.compile(r"\bgen_salt\s*\(\s*'(md5|des|xdes)'", re.I)
_DIGEST = re.compile(r"\bdigest\s*\([^;]*?,\s*'(md5|sha1)'\s*\)", re.I)


def _sql(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        for m in _GEN_SALT.finditer(l):
            s.add(i + 1, "PQC-SCR-010", "rojo", f"gen_salt('{m.group(1).lower()}')", "SQL_PASSWORD", "hash",
                  _t("SQL_SAL_DEBIL", v=m.group(1).lower()), "pgcrypto")
            cub.add(i + 1)
        for m in _DIGEST.finditer(l):
            v = m.group(1).lower()
            s.add(i + 1, "PQC-SCR-011", "amarillo", "MD5" if v == "md5" else "SHA-1", "MD5" if v == "md5" else "SHA1",
                  "hash", _t("SQL_DIGEST", v=v, n="MD5" if v == "md5" else "SHA-1"), "pgcrypto")
            cub.add(i + 1)


# --------------------------------------------------------------------------- entrada
_FAMILIAS_LLAVE = {"RSA", "ECC", "DSA", "ECDSA"}


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-SCR-*, líneas que cubren: el motor no les aplica las genéricas de llaves)."""
    tipo = tipo_script(rel)
    if tipo is None:
        return [], set()
    low = texto.lower()
    if tipo == "sql":
        if "gen_salt" not in low and "digest" not in low:
            return [], set()
    elif not any(p in low for p in ("openssl", "ssh-keygen")):
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    lineas = sin_comentarios(texto, tipo)
    if tipo == "sql":
        _sql(lineas, s, cub)
    else:
        _script(_logicas(lineas, tipo), s, cub)
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub


def filtrar_genericas(hallazgos: list[Hallazgo], cubiertas: set[int]) -> list[Hallazgo]:
    """Quita las reglas genéricas de llaves en las líneas que ya explica una regla PQC-SCR-*."""
    if not cubiertas:
        return hallazgos
    return [h for h in hallazgos
            if not (h.linea in cubiertas and h.nivel != "verde" and h.evidencia.get("familia") in _FAMILIAS_LLAVE)]


# --------------------------------------------------------------------------- cuadernos Jupyter
MAX_CUADERNO = 50 * 1024 * 1024  # ya no se usa en el escaneo: rige el tope único --max-kb (2 MB por defecto)


def es_cuaderno(nombre: str) -> bool:
    return nombre.lower().endswith(".ipynb")


def _fuente(celda: dict) -> list[str]:
    src = celda.get("source", celda.get("input", ""))  # nbformat 4: `source`; nbformat 3: `input`
    if isinstance(src, str):
        return src.splitlines(keepends=True)
    return [x for x in src if isinstance(x, str)]


def escanear_cuaderno(texto: str, rel: str) -> list[Hallazgo]:
    """Hallazgos de un `.ipynb`: solo celdas de código; las salidas no se leen ni se copian."""
    from .escaner import escanear_texto  # import tardío: escaner importa este módulo
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return []
    celdas = datos.get("cells") if isinstance(datos, dict) else None
    if celdas is None and isinstance(datos, dict):  # nbformat 3: worksheets[].cells
        celdas = [c for w in datos.get("worksheets", []) if isinstance(w, dict) for c in w.get("cells", [])]
    if not isinstance(celdas, list):
        return []
    lineas_archivo = texto.splitlines()
    pos = 0  # desde dónde buscar la próxima línea de código en el archivo
    salida: list[Hallazgo] = []
    for n, c in enumerate(celdas, 1):
        if not isinstance(c, dict) or c.get("cell_type") != "code":
            continue
        fuente = _fuente(c)
        if not fuente:
            continue
        # línea del archivo donde está cada línea del código de la celda
        mapa: list[int] = []
        for ln in fuente:
            cod = json.dumps(ln.rstrip("\n"), ensure_ascii=False)
            cod2 = json.dumps(ln, ensure_ascii=False)
            hallada = None
            for j in range(pos, min(len(lineas_archivo), pos + 5000)):
                if lineas_archivo[j].strip().rstrip(",") in (cod, cod2):
                    hallada = j
                    break
            if hallada is None:
                mapa.append(mapa[-1] if mapa else max(pos, 0) + 1)
            else:
                mapa.append(hallada + 1)
                pos = hallada + 1
        codigo = "".join(fuente)
        primera = fuente[0].lstrip()
        nombre = "celda.sh" if re.match(r"%%(?:bash|sh)\b|%%script\s+(?:bash|sh|zsh)\b", primera) else "celda.py"
        if nombre == "celda.sh":
            codigo = codigo.split("\n", 1)[1] if "\n" in codigo else ""
            offset = 1
        else:
            offset = 0
        hallazgos = escanear_texto(codigo, nombre)
        if nombre == "celda.py":  # `!comando` de la celda: las mismas reglas de scripts
            sh = "\n".join(re.sub(r"^(\s*)!", r"\1 ", l) if l.lstrip().startswith("!") else "" for l in codigo.splitlines())
            extra, cub = revisar(sh, "celda.sh")
            hallazgos = filtrar_genericas(hallazgos, cub) + extra
        for h in hallazgos:
            k = (h.linea or 1) - 1 + offset
            h.archivo = rel
            h.evidencia = {**h.evidencia, "celda": n, "linea_en_celda": k + 1}
            h.linea = mapa[k] if k < len(mapa) else (mapa[-1] if mapa else 1)
            salida.append(h)
    return salida
