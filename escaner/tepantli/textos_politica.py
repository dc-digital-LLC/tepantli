"""Traducciones al inglés de la ayuda de `pqc-scan politica` (se suman a textos_cli.AYUDA_EN)."""
from __future__ import annotations

DESCRIPCION = """Compara un servidor TLS contra un perfil (moderno o intermedio) y dice pasa o no pasa, con el motivo de cada campo.

Perfiles tecleados por Tepantli citando TLSRef 6.0 (sin copiar archivos). Es una vara de medir, no una certificación.
Un campo que no se pudo confirmar sale en gris y el código de salida es 3: nunca cuenta como pasado.
PRIVACIDAD: solo se conecta al servidor que tú escribes (una conexión normal, 4 cortas para las versiones y un saludo
corto del intercambio de llaves); nada se manda a terceros. Con --propuesta-ssh no se conecta a nadie: lee tu
/etc/os-release (o el archivo que indiques) y escribe en una COPIA el archivo de endurecimiento de SSH de tu distro."""

AYUDA_EN: dict[str, str] = {
    "Compara un servidor TLS contra el perfil moderno o intermedio (pasa o no pasa, por campo).":
        "Compares a TLS server against the modern or intermediate profile (pass or fail, per field).",
    DESCRIPCION: """Compares a TLS server against a profile (modern or intermediate) and says pass or fail, with the reason for each field.

Profiles typed by Tepantli citing TLSRef 6.0 (no files copied). It is a yardstick, not a certification.
A field that could not be confirmed shows in grey and the exit code is 3: it never counts as passed.
PRIVACY: it only connects to the server you type (one normal connection, 4 short ones for the versions and a short
hello for the key exchange); nothing is sent to third parties. With --propuesta-ssh it connects to nobody: it reads your
/etc/os-release (or the file you give) and writes, in a COPY, the SSH hardening file for your distro.""",
    "servidores TLS a comparar (puerto 443 por defecto)": "TLS servers to compare (port 443 by default)",
    "perfil contra el que se compara (por defecto intermedio)": "profile to compare against (intermediate by default)",
    "no se conecta a nadie: escribe en CARPETA (una copia, nunca en /etc) el archivo propuesto de endurecimiento de SSH de tu distro (guías de ssh-audit, MIT) y lista los pasos a mano; nada se aplica":
        "connects to nobody: writes in FOLDER (a copy, never in /etc) the proposed SSH hardening file for your distro (ssh-audit guides, MIT) and lists the manual steps; nothing is applied",
    "con --propuesta-ssh: archivo os-release de la distro del servidor (por defecto /etc/os-release)":
        "with --propuesta-ssh: os-release file of the server's distro (default /etc/os-release)",
    "segundos por conexión (5)": "seconds per connection (5)",
    "segundos de pausa entre conexiones (0)": "seconds to pause between connections (0)",
}
