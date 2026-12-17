"""`pqc-scan ci --plantilla github|gitlab|jenkins|azure|bitbucket` (R17.5): configuración de CI lista para copiar.

Solo IMPRIME (o escribe en `--salida` si tú lo pides). Cada plantilla instala pqc-scan desde el repositorio de
Tepantli (tu espejo; sin descargas con curl ni wget), revisa solo las líneas nuevas contra la rama base
(`codigo --diff`), publica el resumen sin código y falla si hay rojos nuevos. Sin red extra y sin tokens nuevos:
la base se compara con `git archive` local. En GitHub se usan las acciones con los SHA que ya están fijados
en este repositorio.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PLANTILLAS = ("github", "gitlab", "jenkins", "azure", "bitbucket")

# Dónde instalar el escáner: no hay URL pública todavía; se reemplaza por tu espejo del repositorio.
ESCANER = "git+https://REEMPLAZA-CON-TU-ESPEJO/tepantli.git#subdirectory=escaner"

# SHA ya fijados en este repositorio (.github/workflows/pqc-scan.yml)
SHA_CHECKOUT = "11d5960a326750d5838078e36cf38b85af677262"  # actions/checkout v4.4.0
SHA_ARTIFACT = "ea165f8d65b6e75b540449e92b4886f43607fa02"  # actions/upload-artifact v4.6.2
SHA_SARIF = "819595899d1cfe1cc8699600736abce75d59edb3"  # github/codeql-action v4.39.6 (MIT), confirmado con git ls-remote en R19.3

T = {
    "es": {
        "cab": "Plantilla de {ci} para pqc-scan (Tepantli). Revisa solo las líneas NUEVAS contra la rama base, publica el resumen\n"
               "sin código y falla si hay rojos nuevos. Solo lee el repositorio; no manda código ni resultados fuera del runner.",
        "reemplaza": "Reemplaza REEMPLAZA-CON-TU-ESPEJO por la dirección de tu copia del repositorio de Tepantli (todavía no hay una pública).",
        "sin_tokens": "No usa tokens nuevos ni descargas con curl/wget: la base se compara con `git archive` local.",
        "sarif": "SARIF (sin código) a Code scanning: necesita security-events: write, que NO existe en pull requests de forks.\n"
                 "# Si no lo quieres, borra el permiso y el paso 'Subir SARIF'. Ver escaner/README.md, \"SARIF\".",
        "accion": "Reemplaza REEMPLAZA-CON-EL-SHA por el SHA de un commit del repositorio de Tepantli que hayas revisado (no uses @main).",
        "jenkins": "Jenkins (Pipeline multibranch: CHANGE_TARGET existe en las ramas de PR). Necesita git y Python 3.10+ en el agente.\n"
                   "// Sintaxis escrita de memoria: por confirmar en la documentación de Jenkins (the pending-items list).",
        "azure": "Azure Pipelines. Necesita git y Python 3.10+ en el agente (ubuntu-latest los trae).\n"
                 "# Sintaxis escrita de memoria: por confirmar en la documentación de Azure (the pending-items list).",
        "bitbucket": "Bitbucket Pipelines (pipeline de pull requests). Define PQC_ESCANER como variable del repositorio si no quieres editar el archivo.\n"
                     "# Sintaxis escrita de memoria: por confirmar en la documentación de Bitbucket (the pending-items list).",
    },
    "en": {
        "cab": "{ci} template for pqc-scan (Tepantli). Checks only the NEW lines against the base branch, publishes a code-free\n"
               "summary and fails on new red findings. Read-only: no code or results leave the runner.",
        "reemplaza": "Replace REEMPLAZA-CON-TU-ESPEJO with the address of your copy of the Tepantli repository (there is no public one yet).",
        "sin_tokens": "No new tokens and no curl/wget downloads: the base is compared with a local `git archive`.",
        "sarif": "SARIF (code-free) to Code scanning: needs security-events: write, which does NOT exist on pull requests from forks.\n"
                 "# If you do not want it, delete the permission and the 'Upload SARIF' step. See escaner/README.md, \"SARIF\".",
        "accion": "Replace REEMPLAZA-CON-EL-SHA with the SHA of a Tepantli repository commit you reviewed (do not use @main).",
        "jenkins": "Jenkins (multibranch Pipeline: CHANGE_TARGET exists on PR branches). Needs git and Python 3.10+ on the agent.\n"
                   "// Syntax written from memory: to be confirmed in the Jenkins docs (the pending-items list).",
        "azure": "Azure Pipelines. Needs git and Python 3.10+ on the agent (ubuntu-latest has them).\n"
                 "# Syntax written from memory: to be confirmed in the Azure docs (the pending-items list).",
        "bitbucket": "Bitbucket Pipelines (pull-request pipeline). Set PQC_ESCANER as a repository variable if you do not want to edit the file.\n"
                     "# Syntax written from memory: to be confirmed in the Bitbucket docs (the pending-items list).",
    },
}

NOMBRE = {"github": "GitHub Actions", "gitlab": "GitLab CI", "jenkins": "Jenkins", "azure": "Azure Pipelines", "bitbucket": "Bitbucket Pipelines"}

# Núcleo en shell POSIX para Jenkins, Azure y Bitbucket. Entrada: la variable RAMA (rama base del PR; vacía fuera de PR).
# Sin barras invertidas ni $( ): Groovy se come las barras al final de línea y Azure expande $(nombre).
NUCLEO = r"""set +e
PQC_ESCANER="${PQC_ESCANER:-@ESCANER@}"
python -m pip install --quiet --disable-pip-version-check "$PQC_ESCANER"
BASE=""
args="codigo . --json pqc.json --markdown pqc-resumen.md --falla-en rojo"
if [ -n "$RAMA" ]; then
  BASE="origin/$RAMA"
  git fetch --no-tags --quiet origin "+refs/heads/$RAMA:refs/remotes/origin/$RAMA" || true
  args="$args --diff $BASE"
fi
pqc-scan $args
codigo=$?
if [ -f pqc-resumen.md ]; then cat pqc-resumen.md; fi
resumen_ok=0
if [ -n "$BASE" ] && [ -f pqc.json ]; then
  base_dir=`mktemp -d`
  if git archive "$BASE" | tar -x -C "$base_dir" 2>/dev/null; then
    pqc-scan codigo . --json pqc-completo.json >/dev/null 2>&1
    (cd "$base_dir" && pqc-scan codigo . --json "$OLDPWD/pqc-base.json" >/dev/null 2>&1)
    if [ -f pqc-completo.json ] && [ -f pqc-base.json ]; then
      pqc-scan resumen-pr --resultados pqc-completo.json --base pqc-base.json --idioma @IDIOMA@ --salida pqc-resumen-pr.md && resumen_ok=1
    fi
  fi
  rm -rf "$base_dir"
elif [ -f pqc.json ]; then
  pqc-scan resumen-pr --resultados pqc.json --idioma @IDIOMA@ --salida pqc-resumen-pr.md && resumen_ok=1
fi
if [ "$resumen_ok" -eq 1 ]; then cat pqc-resumen-pr.md; fi
exit $codigo"""


GITLAB = r"""variables:
  PQC_RUTA: "."                 # carpeta a revisar
  PQC_FALLA_EN: "rojo"          # rojo | amarillo
  PQC_EXCLUIR: ""               # globs separados por espacio (también se lee .pqcignore)
  # De dónde instalar el escáner: especificación pip de tu espejo del repositorio de Tepantli (o una carpeta local).
  PQC_ESCANER: "git+https://REEMPLAZA-CON-TU-ESPEJO/tepantli.git#subdirectory=escaner"
  PQC_IDIOMA: "es"              # idioma del resumen: es | en
  PQC_EXCEPCIONES: ""           # ruta de excepciones.json desde la raíz (opcional): avisa si vencen y las vencidas dejan de ocultar

pqc-scan:
  stage: test
  image: python:3.12            # trae git; la variante -slim no
  variables:
    GIT_DEPTH: "0"              # historial completo para poder comparar
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - python -m pip install --quiet --disable-pip-version-check "$PQC_ESCANER"
    - |
      set +e
      set -f  # que el shell no expanda los globs de PQC_EXCLUIR
      args="codigo $PQC_RUTA --json pqc.json --cbom pqc-cbom.json --markdown pqc-resumen.md --codequality gl-code-quality.json --falla-en $PQC_FALLA_EN"
      if [ "$PQC_RUTA" != "." ]; then args="$args --prefijo $PQC_RUTA"; fi
      exc_pr=""
      if [ -n "$PQC_EXCEPCIONES" ]; then
        if [ -f "$PQC_EXCEPCIONES" ]; then exc_pr="--excepciones $PQC_EXCEPCIONES"; args="$args $exc_pr"
        else echo "Aviso: no existe el archivo de excepciones $PQC_EXCEPCIONES; se ignora."; fi
      fi
      for patron in $PQC_EXCLUIR; do args="$args --excluir $patron"; done
      base_ref="${CI_MERGE_REQUEST_DIFF_BASE_SHA:-$CI_MERGE_REQUEST_TARGET_BRANCH_SHA}"
      if [ -n "$base_ref" ]; then
        git fetch --quiet origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" || true
        echo "Revisando solo las líneas nuevas contra $base_ref"
        args="$args --diff $base_ref"
      else
        echo "Escaneo completo de $PQC_RUTA"
      fi
      pqc-scan $args
      codigo=$?
      [ -f pqc-resumen.md ] && cat pqc-resumen.md

      # Resumen para el MR (sin código): rojos nuevos contra la base, todo local.
      case "$PQC_IDIOMA" in es|en) ;; *) PQC_IDIOMA=es ;; esac
      resumen_ok=0
      if [ -n "$base_ref" ] && [ -f pqc.json ]; then
        base_dir=$(mktemp -d)
        comunes=""
        for patron in $PQC_EXCLUIR; do comunes="$comunes --excluir $patron"; done
        if git archive "$base_ref" | tar -x -C "$base_dir" 2>/dev/null && [ -d "$base_dir/$PQC_RUTA" ]; then
          exc_base=""
          if [ -n "$PQC_EXCEPCIONES" ] && [ -f "$base_dir/$PQC_EXCEPCIONES" ]; then exc_base="--excepciones $PQC_EXCEPCIONES"; fi
          pqc-scan codigo "$PQC_RUTA" --json pqc-completo.json $comunes $exc_pr >/dev/null 2>&1
          (cd "$base_dir" && pqc-scan codigo "$PQC_RUTA" --json "$OLDPWD/pqc-base.json" $comunes $exc_base >/dev/null 2>&1)
          if [ -f pqc-completo.json ] && [ -f pqc-base.json ] \
             && pqc-scan resumen-pr --resultados pqc-completo.json --base pqc-base.json \
                  --idioma "$PQC_IDIOMA" --salida pqc-resumen-pr.md; then
            resumen_ok=1
          fi
        fi
        rm -rf "$base_dir"
      elif [ -f pqc.json ]; then
        pqc-scan resumen-pr --resultados pqc.json --idioma "$PQC_IDIOMA" --salida pqc-resumen-pr.md && resumen_ok=1
      fi
      [ "$resumen_ok" -eq 1 ] && cat pqc-resumen-pr.md
      exit $codigo
  artifacts:
    when: always
    expose_as: "pqc-scan"
    paths:
      - pqc.json
      - pqc-cbom.json
      - pqc-resumen.md
      - pqc-resumen-pr.md
    reports:
      codequality: gl-code-quality.json
    expire_in: 30 days
"""


def _nucleo(idioma: str, sangria: int, rama: str) -> str:
    t = NUCLEO.replace("@ESCANER@", ESCANER).replace("@IDIOMA@", idioma)
    t = f'RAMA="{rama}"\n' + t
    return "\n".join((" " * sangria + l) if l else "" for l in t.split("\n"))


def _cab(clave: str, idioma: str, marca: str, extra: tuple[str, ...] = ()) -> str:
    t = T[idioma]
    lineas = t["cab"].format(ci=NOMBRE[clave]).split("\n") + [t["sin_tokens"], t["reemplaza"], *extra]
    return "\n".join(f"{marca} {l}" if l.strip() else marca for l in lineas)


def github(idioma: str) -> str:
    t = T[idioma]
    return f"""{_cab("github", idioma, "#", (t["accion"],))}
# {t["sarif"]}
name: pqc-scan

on:
  pull_request:

permissions:
  contents: read
  security-events: write   # solo para subir el SARIF

jobs:
  criptografia:
    name: Criptografía postcuántica
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA_CHECKOUT} # v4.4.0
        with:
          fetch-depth: 0   # necesario para comparar contra la rama base

      - name: pqc-scan
        uses: TU-CUENTA/tepantli/.github/actions/pqc-scan@REEMPLAZA-CON-EL-SHA
        with:
          ruta: "."
          falla-en: rojo
          idioma: "{idioma}"
          sarif: "true"    # escribe pqc.sarif (sin código); lo sube el paso de abajo

      - name: {"Subir SARIF" if idioma == "es" else "Upload SARIF"}
        if: always() && hashFiles('pqc.sarif') != ''
        uses: github/codeql-action/upload-sarif@{SHA_SARIF} # v4.39.6
        with:
          sarif_file: pqc.sarif

      - name: Guardar reporte
        if: always()
        uses: actions/upload-artifact@{SHA_ARTIFACT} # v4.6.2
        with:
          name: pqc-scan
          path: |
            pqc.json
            pqc-cbom.json
            pqc-resumen.md
            pqc-resumen-pr.md
          if-no-files-found: ignore
"""


def gitlab(idioma: str) -> str:
    uso = ("Uso: guárdalo como .gitlab-ci.yml o inclúyelo con `include: - local:`." if idioma == "es"
           else "Use: save it as .gitlab-ci.yml or include it with `include: - local:`.")
    return _cab("gitlab", idioma, "#", (uso,)) + "\n\n" + GITLAB


def jenkins(idioma: str) -> str:
    t = T[idioma]
    return f"""{_cab("jenkins", idioma, "//")}
// {t["jenkins"]}
pipeline {{
  agent any
  options {{ timestamps() }}
  stages {{
    stage('pqc-scan') {{
      steps {{
        sh '''
{_nucleo(idioma, 10, "$CHANGE_TARGET")}
        '''
      }}
    }}
  }}
  post {{
    always {{
      archiveArtifacts artifacts: 'pqc.json, pqc-cbom.json, pqc-resumen.md, pqc-resumen-pr.md', allowEmptyArchive: true
    }}
  }}
}}
"""


def azure(idioma: str) -> str:
    t = T[idioma]
    return f"""{_cab("azure", idioma, "#")}
# {t["azure"]}
trigger: none
pr:
  branches:
    include: ["*"]

pool:
  vmImage: ubuntu-latest

steps:
  - checkout: self
    fetchDepth: 0   # historial completo para comparar contra la rama base

  - task: UsePythonVersion@0
    inputs:
      versionSpec: "3.12"

  - bash: |
{_nucleo(idioma, 6, "${SYSTEM_PULLREQUEST_TARGETBRANCH#refs/heads/}")}
    displayName: pqc-scan

  - bash: |
      mkdir -p pqc-informe
      cp -f pqc.json pqc-cbom.json pqc-resumen.md pqc-resumen-pr.md pqc-informe/ 2>/dev/null || true
      if [ -f pqc-resumen-pr.md ]; then echo "##vso[task.uploadsummary]$PWD/pqc-resumen-pr.md"; fi
    displayName: Resumen del pipeline
    condition: always()

  # Solo se publica la carpeta pqc-informe (resumen y reportes sin código), nunca el repositorio entero.
  - task: PublishPipelineArtifact@1
    condition: always()
    inputs:
      targetPath: pqc-informe
      artifact: pqc-scan
    displayName: Guardar reporte
"""


def bitbucket(idioma: str) -> str:
    t = T[idioma]
    return f"""{_cab("bitbucket", idioma, "#")}
# {t["bitbucket"]}
image: python:3.12

clone:
  depth: full   # historial completo para comparar contra la rama base

pipelines:
  pull-requests:
    "**":
      - step:
          name: pqc-scan
          script:
            - |
{_nucleo(idioma, 14, "$BITBUCKET_PR_DESTINATION_BRANCH")}
          artifacts:
            - pqc.json
            - pqc-cbom.json
            - pqc-resumen.md
            - pqc-resumen-pr.md
"""


GENERADORES = {"github": github, "gitlab": gitlab, "jenkins": jenkins, "azure": azure, "bitbucket": bitbucket}


def plantilla(clave: str, idioma: str = "es") -> str:
    if clave not in GENERADORES:
        raise ValueError(f"plantilla desconocida: {clave} (usa: {', '.join(PLANTILLAS)})")
    if idioma not in T:
        raise ValueError("idioma debe ser 'es' o 'en'")
    return GENERADORES[clave](idioma)


def registrar(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "ci", help="Imprime la configuración de CI lista para copiar (GitHub, GitLab, Jenkins, Azure, Bitbucket); no escribe nada",
        description="Imprime una plantilla de CI que instala pqc-scan desde el repositorio, revisa solo las líneas nuevas "
                    "contra la rama base, publica el resumen sin código y falla con rojos nuevos. Sin red extra y sin tokens.")
    p.add_argument("--plantilla", required=True, choices=PLANTILLAS, help="sistema de CI")
    p.add_argument("--idioma", choices=["es", "en"], default="es", help="idioma de los comentarios (por defecto: es)")
    p.add_argument("--salida", metavar="ARCHIVO", help="escribe la plantilla aquí en vez de imprimirla")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args: argparse.Namespace) -> int:
    texto = plantilla(args.plantilla, args.idioma)
    if args.salida:
        Path(args.salida).write_text(texto, encoding="utf-8")
        print(f"Escribí {args.salida}", file=sys.stderr)
    else:
        sys.stdout.write(texto)
    return 0
