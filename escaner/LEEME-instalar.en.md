# Install pqc-scan with a single command (English edition)

English pair of [LEEME-instalar.md](LEEME-instalar.md) (Spanish). `tepantli` is the same command as `pqc-scan`.

From the repository root, standing in the folder you want to review:

```bash
bash /path/to/repo/instalar.sh
```

The script:

1. Installs `pqc-scan` with **pipx** if it exists; otherwise into a local environment (`~/.pqc-scan/venv`, change it with `PQC_VENV=...`). It installs from the local `escaner/` folder (the repository is still private).
2. Runs `pqc-scan doctor` (Python, OpenSSL, `cryptography`, git and the `.pqc/` folder; no internet) and tells you what to do if something is yellow or red.
3. Runs a first scan of the current folder. It only looks; it changes nothing.

To try the included demo (a real result in minutes): `bash instalar.sh pruebas/demo/tienda` (on Windows, `-Ruta pruebas\demo\tienda`). Without internet (for example on a machine that already has `cryptography` and `setuptools`): `PQC_SIN_PIPX=1 PQC_VENV_SISTEMA=1 PQC_PIP_OPCIONES="--no-index --no-build-isolation" bash instalar.sh`; `PQC_FUENTE` also accepts a `.whl` file.

It works the same on Linux and macOS. On **Windows** (PowerShell 5 or 7) use `instalar.ps1` from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\instalar.ps1
```

It uses pipx if you have it; otherwise an environment in `%LOCALAPPDATA%\pqc-scan` (change it with `PQC_VENV`). It installs from the `escaner\` folder (not on PyPI yet), asks for no administrator permission and downloads nothing outside `pip`. `.\instalar.ps1 -Probar` only shows what it would do. `PQC_SIN_PIPX=1` forces the local environment on all three systems.

## "No install" option: one file `pqc-scan.pyz`

If you already have Python 3.10+ and the `cryptography` library, you can build a single file and run it with no install (there is no download: you build it on your machine from this repository; nothing is published yet):

```bash
python3 escaner/hacer_pyz.py -o pqc-scan.pyz        # build it (standard library only)
python3 pqc-scan.pyz codigo pruebas/demo/tienda      # use it like pqc-scan
python3 pqc-scan.pyz mcp --raiz . --solo-lectura     # the MCP connector too
```

It holds only the `tepantli` package; output is reproducible. `cryptography` is **not** bundled: if it is missing, commands that read certificates and keys say so clearly, and `pip install cryptography` fixes it. The repository's `datos/` files are read from the `datos/` folder where you run the command. The `.pyz` is in `.gitignore` and is never committed. The rule stands: nothing leaves your computer.

## Privacy

Your code never leaves your computer. Scanning uses no network. The only thing that downloads anything from the internet is `pip`, once, to fetch the `cryptography` library.

## Measured time (Linux sandbox, clean folder, `pip` with network, 2026-12-11)

| Path | Install + first scan |
|---|---|
| local venv (`python -m venv` + `pip install` from `escaner/`) | 6 s |
| full `instalar.sh` with `doctor` and scan (Linux) | 16 s |
| pipx | 8 s |

Goal: under 5 minutes. It is met by a wide margin. With an empty pip cache on a slow machine it can take longer, but the only heavy work is downloading `cryptography`.

## Public command (NOT active yet)

When it is published to PyPI (not yet), the script and the README change to:

```bash
pip install tepantli    # or: pipx install tepantli (when published); the package is called tepantli; the command is still pqc-scan
pqc-scan codigo .
```

## Summary for the company app

`pqc-scan codigo . --salida-nube resumen.json` saves only rule, level, algorithm, file, line and category. Never snippets or code text.
