"""Valida la COPIA con la herramienta oficial del servidor, si está instalada (nunca el original, nunca recarga nada).

sshd -t, apachectl -t (o apache2ctl), haproxy -c. Si no existen en el sistema, se omite.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from ..seguro import programa_en_path as _which   # S38-03: nunca un programa de la carpeta actual (repo)


def _comando(tipo: str, copia: Path) -> list[str] | None:
    if tipo == "ssh":
        exe = _which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None)
        return [exe, "-t", "-f", str(copia)] if exe else None
    if tipo == "ssh-cliente":
        exe = _which("ssh")  # `ssh -G` solo imprime la configuración: no abre ninguna conexión
        return [exe, "-G", "-F", str(copia), "pqc-validacion.invalido"] if exe else None
    if tipo == "apache":
        exe = _which("apachectl") or _which("apache2ctl")
        return [exe, "-t", "-f", str(copia)] if exe else None
    if tipo == "haproxy":
        exe = _which("haproxy")
        return [exe, "-c", "-f", str(copia)] if exe else None
    return None


def validar_copia(tipo: str, copia: str | Path, idioma: str = "es") -> tuple[str, str]:
    """Devuelve ("ok"|"falla"|"omitido", texto). Solo corre la prueba de sintaxis sobre la copia."""
    en = idioma == "en"
    if tipo == "tomcat":  # Tomcat no trae un comando de solo-validar: se comprueba que el XML siga bien formado
        from xml.etree import ElementTree
        try:
            ElementTree.parse(str(copia))
        except (ElementTree.ParseError, OSError) as e:
            return "falla", (f"the XML of the copy is not well formed: {e}" if en
                             else f"el XML de la copia no está bien formado: {e}")
        return "ok", ("the XML of the copy is well formed (it does not validate Tomcat's attributes)" if en
                      else "el XML de la copia está bien formado (no valida los atributos de Tomcat)")
    cmd = _comando(tipo, Path(copia))
    if cmd is None:
        return "omitido", ("no validation tool is installed on this computer; the test is skipped" if en
                           else "no hay herramienta de validación instalada en este equipo; se omite la prueba")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "omitido", (f"I could not run {Path(cmd[0]).name}: {e}" if en
                           else f"no pude correr {Path(cmd[0]).name}: {e}")
    salida = (r.stdout + r.stderr).strip()
    nombre = " ".join(Path(cmd[0]).name if i == 0 else a for i, a in enumerate(cmd[:2]))
    if r.returncode == 0:
        return "ok", f"{nombre} approved the copy" if en else f"{nombre} aprobó la copia"
    return "falla", (f"{nombre} did not approve the copy: {salida[:500]}" if en
                     else f"{nombre} no aprobó la copia: {salida[:500]}")
