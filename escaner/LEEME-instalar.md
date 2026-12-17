# Instalar pqc-scan con un solo comando

Desde la raíz del repositorio, parado en la carpeta que quieres revisar:

```bash
bash /ruta/al/repo/instalar.sh
```

El script:

1. Instala `pqc-scan` con **pipx** si existe; si no, en un entorno local (`~/.pqc-scan/venv`, cámbialo con `PQC_VENV=...`). Se instala desde la carpeta local `escaner/` (el repositorio todavía es privado).
2. Corre `pqc-scan doctor` (Python, OpenSSL, `cryptography`, git y la carpeta `.pqc/`; sin internet) y te dice qué hacer si algo está en amarillo o rojo.
3. Corre un primer escaneo de la carpeta actual. Solo mira, no cambia nada.

Para probar con la demo incluida (un resultado real en minutos): `bash instalar.sh pruebas/demo/tienda` (en Windows, `-Ruta pruebas\demo\tienda`). Sin internet (por ejemplo, en una máquina que ya tiene `cryptography` y `setuptools`): `PQC_SIN_PIPX=1 PQC_VENV_SISTEMA=1 PQC_PIP_OPCIONES="--no-index --no-build-isolation" bash instalar.sh`; `PQC_FUENTE` también acepta un archivo `.whl`.

Funciona igual en Linux y macOS. En **Windows** (PowerShell 5 o 7) usa `instalar.ps1` desde la raíz del repositorio:

```powershell
powershell -ExecutionPolicy Bypass -File .\instalar.ps1
```

Usa pipx si lo tienes; si no, un entorno en `%LOCALAPPDATA%\pqc-scan` (cámbialo con `PQC_VENV`). Instala desde la carpeta `escaner\` (todavía no está en PyPI), no pide permisos de administrador y no descarga nada fuera de `pip`. `.\instalar.ps1 -Probar` solo muestra qué haría. `PQC_SIN_PIPX=1` fuerza el entorno local en los tres sistemas.

## Opción «sin instalar»: un solo archivo `pqc-scan.pyz` / "No install" option: one file

**ES.** Si ya tienes Python 3.10 o más y la librería `cryptography`, puedes armar un archivo único y correrlo sin instalar nada (no hay descarga: se arma en tu computadora, desde este repositorio; todavía no se publica):

```bash
python3 escaner/hacer_pyz.py -o pqc-scan.pyz        # lo arma (solo biblioteca estándar)
python3 pqc-scan.pyz codigo pruebas/demo/tienda      # úsalo igual que pqc-scan
python3 pqc-scan.pyz mcp --raiz . --solo-lectura     # también el conector MCP
```

Lleva solo el paquete `tepantli` (sin pruebas ni `__pycache__`); la salida es reproducible (mismo orden y fechas fijas). `cryptography` **no** viene dentro: si falta, los comandos que leen certificados y llaves (`codigo`, `red`, …) lo dicen con un mensaje claro y `pip install cryptography` lo arregla. Los archivos de `datos/` del repositorio (normas, proveedores) no van dentro: se leen de la carpeta `datos/` donde corras el comando, igual que con la instalación normal. El `.pyz` está en `.gitignore`: no se sube al repositorio. Sigue valiendo la regla: nada sale de tu computadora.

**EN.** If you already have Python 3.10+ and the `cryptography` library, you can build a single file and run it with no install (there is no download: you build it on your machine from this repository; nothing is published yet):

```bash
python3 escaner/hacer_pyz.py -o pqc-scan.pyz        # build it (standard library only)
python3 pqc-scan.pyz codigo pruebas/demo/tienda      # use it like pqc-scan
python3 pqc-scan.pyz mcp --raiz . --solo-lectura     # the MCP connector too
```

It holds only the `tepantli` package (no tests, no `__pycache__`); output is reproducible (fixed order and dates). `cryptography` is **not** bundled: if it is missing, commands that read certificates and keys (`codigo`, `red`, ...) say so clearly, and `pip install cryptography` fixes it. The repository's `datos/` files (norms, providers) are not bundled: they are read from the `datos/` folder where you run the command, same as the normal install. The `.pyz` is in `.gitignore` and is never committed. The rule stands: nothing leaves your computer.

## Privacidad

Tu código nunca sale de tu computadora. El escaneo no usa red. Lo único que baja algo de internet es `pip`, una vez, para traer la librería `cryptography`.

## Tiempo medido (sandbox de Linux, carpeta limpia, `pip` con red, 2026-12-11)

| Camino | Instalar + primer escaneo |
|---|---|
| venv local (`python -m venv` + `pip install` de `escaner/`) | 6 s |
| `instalar.sh` completo con `doctor` y escaneo (Linux, 2026-12-11) | 16 s |
| pipx | 8 s |

Meta: menos de 5 minutos. Se cumple de sobra (menos de 10 segundos). Con caché de pip vacía en una máquina lenta puede tardar más, pero el único trabajo pesado es bajar `cryptography`.

## Comando público (todavía NO activo)

Cuando se publique en PyPI (todavía no), el script y el README cambian a:

```bash
pip install tepantli    # o: pipx install tepantli (cuando se publique); el paquete se llama tepantli; el comando sigue siendo pqc-scan
pqc-scan codigo .
```

## Resumen para la app de paga

`pqc-scan codigo . --salida-nube resumen.json` guarda solo regla, nivel, algoritmo, archivo, línea y categoría. Nunca fragmentos ni texto del código.
