# pqc-scan — old-cryptography scanner (English edition)

English pair of [README.md](README.md) (Spanish). `tepantli` is the same command as `pqc-scan`.

It finds the cryptography in your code that a quantum computer can break (RSA, elliptic curves, DH, DSA), the cryptography that is already broken today (SHA-1, MD5, short keys, TLS 1.0/1.1, SSLv3) and tells you **what is happening and how to fix it**, in Spanish and in English. It also marks in green what is already post-quantum (ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, liboqs).

It only reads files. It changes nothing and **does not send your code or your results anywhere**: everything runs on your computer or in your own CI. It is an inventory and a migration guide; it is not a certification or a guarantee of legal compliance.

## Your code never leaves your computer

- **It runs where you decide:** on your computer or your own server/CI. Your code is not uploaded to our servers or sent to any outside AI unless you turn that on.
- **Zero internet by default:** `pqc-scan codigo`, `imagen`, `historial`, `panel` and `resumen` connect to nothing. The only exceptions are `pqc-scan red` and `dominio`, and they only connect to the servers you type.
- **No hidden statistics:** there are no usage statistics today. If they ever exist, they will be off by default, anonymous, and only you can turn them on.
- **Only the summary reaches the company app:** if your company connects its account, only the summary leaves (which algorithm, file, line and risk level). **Never the code.**
- **With your AI (MCP connector), only what you ask for:** `pqc-scan mcp` runs on your computer, with no network, only inside the folder you give it, and by default it hands your AI the summary **without the code text** (it only sends it if the AI asks with `incluir_fragmento=true`). Details in [`tepantli/mcp/LEEME.md`](tepantli/mcp/LEEME.md).
- **You can verify it:** the scanner code is open, and the test `tests/test_privacidad.py` fails if anyone adds an internet connection where it does not belong. Full detail: [PRIVACIDAD.en.md](../PRIVACIDAD.en.md).

## Install

Needs Python 3.10 or newer. Today, from a copy of this repository (it is private and nothing is published):

```bash
pip install ./escaner          # from the root of this repository
```

When published (NOT active yet): `pip install tepantli` or `pipx install tepantli`.

No install: `python3 escaner/hacer_pyz.py -o pqc-scan.pyz` builds one file (standard library only) and then `python3 pqc-scan.pyz codigo .` works the same, including the connector (`python3 pqc-scan.pyz mcp --raiz . --solo-lectura`). It does not bundle `cryptography` (if missing, the message tells you `pip install cryptography`). You build it yourself; it is not published and has no download address. Details in [LEEME-instalar.en.md](LEEME-instalar.en.md).

## Use

Add `--idioma en` to any command (or set `PQC_IDIOMA=en`) to get English output.

```bash
pqc-scan codigo .                          # scan the whole folder
pqc-scan codigo . --diff origin/main       # only the lines that are new against main (for PRs)
pqc-scan codigo . --json pqc.json          # save the result as JSON
pqc-scan codigo . --cbom cbom.json         # CBOM inventory (CycloneDX 1.7; --version-cbom 1.6 if your tool does not read 1.7 yet)
pqc-scan codigo . --falla-en amarillo      # also fail on yellow
pqc-scan codigo . --excluir 'pruebas/**'   # ignore paths (.pqcignore is read too)
pqc-scan codigo . --max-kb 10240           # per-file limit (default 2048 KB, the same for everything); skipped files appear as the green notice PQC-INFO-TAMANO
```

A container image that is already built (output of `docker save`, or an OCI layout in a tar), with no Docker, no network and nothing executed:

```bash
pqc-scan imagen my-app.tar                 # applies the layers in order (honors .wh. deletions) with the same rules as `codigo`
pqc-scan imagen my-app.tar --json pqc.json # findings carry the path inside the image, never the contents of a key
```

Whatever it did not review (paths with `..`, links, zstd layers, size limits) appears as the green notice `PQC-INFO-IMAGEN`, with names only.

Quick outside check, from the domain only (only your own domains or ones you have permission for):

```bash
pqc-scan dominio example.com               # traffic light + 3-5 plain-language lines
pqc-scan dominio example.com --idioma en --json
```

It makes 2 connections to the domain you type and nothing else; it sends results nowhere. Optional flags do a little more, always to the domain you type:

```bash
pqc-scan dominio example.com --dns         # DNSSEC algorithms (UDP queries to a resolver)
pqc-scan dominio example.com --web         # a single HEAD / request over HTTPS (HSTS, HTTP/3); no cookies
pqc-scan dominio example.com --correo      # MX, MTA-STS, TLS-RPT and STARTTLS of up to 3 servers (EHLO and STARTTLS only)
pqc-scan red --starttls rdp HOST           # RDP (3389): only the X.224 request that asks for TLS; FTP: --starttls ftp HOST (AUTH TLS only)
pqc-scan arreglar servicios postgresql.conf   # PostgreSQL, Redis, Postfix, Dovecot or MariaDB: diff; --copia, --aplicar, --deshacer
pqc-scan red --lista servers.csv --reanudar .pqc/red-lista   # resumes where it stopped; private progress file (0600), no keys
pqc-scan red --lista servers.csv --permitidos mine.txt       # one host per line; rejects, before connecting, anything not listed (no DNS lookups)
pqc-scan verificar reportes.zip            # a third party checks, offline, that the folder or .zip did not change
pqc-scan red --desde inventory.ini         # builds the list from Ansible, ~/.ssh/config, known_hosts or a kubeconfig, without connecting; never keys or tokens
pqc-scan arreglar dependencias requirements.txt   # also package.json, pom.xml, build.gradle and C/C++ manifests: diff; it never runs pip, npm, mvn or gradle
pqc-scan tareas listar                     # your to-do list (production reds and yellows) with status, owner and date
pqc-scan cuestionario resultado.json --html cuestionario.html   # answers with data for a customer's or insurer's security questionnaire
```

More inventory and evidence commands: `pqc-scan cbom --unir` (one inventory for the whole company), `pqc-scan verificar-manifiesto FOLDER`, `pqc-scan verificar FOLDER|ZIP` (for a third party; it only proves the files match the manifest, not who made them), `pqc-scan junta` (one-page letter for the board), `pqc-scan captura` (TLS, SSH and QUIC from your own packet capture) and `pqc-scan sbom` (a provider's SBOM). The complete list with options is in [COMANDOS.md](COMANDOS.md) (Spanish, generated by the tool).

Other outputs: `--markdown resumen.md` (table for the PR), `--codequality gl.json` (GitLab report) and `--anotaciones-github` (marks on PR lines).

Reports (all local, no network; they never include code, only rule, file and line):

```
pqc-scan resumen pqc.json --plan plan.json --html resumen.html   # 1 page for the owner
pqc-scan resumen pqc.json --pdf resumen.pdf                       # same summary as PDF, built on your computer, no browser
pqc-scan reporte-tecnico pqc.json --plan plan.json --md tecnico.md   # risk matrix and roadmap
pqc-scan reporte-eua pqc.json --plan plan.json --salida eua/          # the same in English, with CBOM
pqc-scan avance --historial .pqc/historial --idioma en --salida avance.html   # what improved since last time
```

All use the same calculation (`tepantli/reportes/plan.py`), so the numbers match.

Exit code: `0` no problems, `1` findings at the `--falla-en` level or worse (red by default), `2` error.

### The text of your code is not saved

By default the JSON (`--json`), the `.pqc/historial/` history, the CBOM, the dashboard and the app **do not carry the text of the code line**: only rule, level, algorithm, file, line, context, explanation and fix. That way a secret written in a comment does not stay in any file. If you really want it (for example to debug), ask for it: `pqc-scan codigo . --json r.json --incluir-fragmento`. The `.pqc/` folder is created with a `.gitignore` that contains `*`.

### Example output

```text
$ pqc-scan codigo . --idioma en
Traffic light: RED  (red 2, yellow 1, green 1)
[RED] PQC-RSA-001 RSA-2048 — app/llaves.py:12
    What is happening: RSA breaks with a quantum computer (Shor's algorithm). ...
    How to fix it: to encrypt or exchange keys use ML-KEM (FIPS 203), preferably hybrid (X25519MLKEM768). ...
```

### What it reviews

Source code in Python, JavaScript/TypeScript, Go, Java, Rust, C#, PHP, Ruby, Kotlin, Scala, Groovy (and Jenkinsfile), Clojure, Swift, C/C++, VB.NET, VB6, Delphi, Perl and Lua; dependency manifests; server and infrastructure configuration (nginx, Apache, HAProxy, `openssl.cnf`, `sshd_config`, Kubernetes, Terraform, CloudFormation, mobile and container files); keys and certificate stores on disk. The exact, up-to-date catalog of rules (names, levels, explanations and fixes in both languages) is printed by `pqc-scan reglas`, and the per-language table is in the Spanish [README.md](README.md#qué-revisa).

### Ignore on purpose

On a line: add the comment `pqc-scan: ignorar` (for example, a SHA-1 that only identifies files). For whole folders: create `.pqcignore` in the root with one pattern per line (`pruebas/**`, `*.min.js`).

## Ready-to-copy CI setup (`ci`)

```
pqc-scan ci --plantilla github        # github | gitlab | jenkins | azure | bitbucket
pqc-scan ci --plantilla azure --idioma en --salida azure-pipelines.yml
```

It prints the template (it writes nothing unless you pass `--salida`). Each one installs pqc-scan from your own copy of the repository (replace `REEMPLAZA-CON-TU-ESPEJO`; there is no public one yet) and reviews **only the new lines** against the base branch (`codigo --diff`).

## Check before every commit (`gancho`)

```bash
pqc-scan gancho instalar   # writes .git/hooks/pre-commit (only when you run it)
pqc-scan gancho probar     # says whether it is installed and what it would do with what you have staged
pqc-scan gancho quitar     # removes it (only if pqc-scan put it there)
```

On `git commit` the hook reviews **only what goes into the commit** and **blocks new production reds**. Reds that already existed, anything in tests or examples, and yellows do not block it.

## Check your installation (`doctor`)

```bash
pqc-scan doctor            # or --idioma en, or --json
pqc-scan mcp --probar      # local MCP hello: tells you whether it is ready to connect to your AI
```

`doctor` looks, **without internet** and without changing anything of yours, at the Python version (3.10 or newer), the OpenSSL that Python uses and whether this computer can offer the hybrid `X25519MLKEM768` exchange (OpenSSL 3.5 or newer), the `cryptography` library, `git`, and whether `.pqc/` is writable. Each point is green, yellow or red with what to do; the exit code is 1 only if something is red. An OpenSSL older than 3.5 does not affect the scanner, only testing connections from that computer.

## With your AI (Claude Code and other MCP clients)

`pqc-scan mcp --raiz .` is a local MCP server (stdio) with the tools `escanear`, `explicar_hallazgo`, `sugerir_cambio`, `reverificar`, `arreglar_tls` (it only proposes the diff, unless `aplicar=true`) and `arreglos_servicios` (diff and manual notices; it never writes), plus `tareas_pendientes`, `cuestionario`, `comparar` and `inventario_sin_red` (read-only: the AI cannot mark tasks as done). In Claude Code:

```bash
claude mcp add --transport stdio pqc-scan -- pqc-scan mcp --raiz .
```

How to connect it to other clients and what each tool does: [`tepantli/mcp/LEEME.md`](tepantli/mcp/LEEME.md).

## GitHub Actions

The Action lives in `.github/actions/pqc-scan`. On a pull request it reviews only the new lines; if old cryptography comes in, the check turns **red**, with a table (level, file:line, algorithm, what is happening, how to fix it) in the job summary and marks on the PR lines. On `push` it does a full scan.

```yaml
# .github/workflows/pqc-scan.yml
on: [pull_request]
permissions:
  contents: read
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # needed to compare against the base branch
      - uses: YOUR-ACCOUNT/tepantli/.github/actions/pqc-scan@REPLACE-WITH-THE-SHA   # your copy; pin it to a commit SHA you reviewed, never @main
        with:
          falla-en: rojo          # or amarillo
```

The job summary is a short Markdown: traffic light, counts, the **new reds** against the base branch, findings that **changed**, and the notice that it is **not a certification** or a guarantee of legal compliance. **It never includes the text of your code.** Choose the language with `idioma: es` (default) or `idioma: en`. You can also produce it by hand: `pqc-scan resumen-pr --resultados cabeza.json --base base.json --idioma en --salida resumen.md`.

### SARIF (optional, off by default)

`pqc-scan codigo . --formato sarif --salida pqc.sarif` writes a SARIF 2.1.0 file that GitHub Code scanning understands. **It carries no code text**: only rule, file, line, level, message and help. In the Action, `sarif: "true"` only **writes** `pqc.sarif` on the runner; uploading it to GitHub is your decision (`subir-sarif: "true"`, off by default, needs the `security-events: write` permission, which does not exist on pull requests from forks).

## GitLab CI

Copy `ci/gitlab/pqc-scan.gitlab-ci.yml` into your project (or include it) and set `PQC_ESCANER` to say where to install the scanner from. On merge requests it compares against `CI_MERGE_REQUEST_DIFF_BASE_SHA` (new lines only) and fails the pipeline on red; on the main branch it scans everything. It saves `pqc.json`, `pqc-cbom.json` and `pqc-resumen.md` as artifacts and publishes findings in the MR Code Quality widget. Language with `PQC_IDIOMA: "es"` or `"en"`.

## Tests

```bash
cd escaner
PYTHONPATH=. python -m pytest -q
```

## Key stores and certificates on disk

`pqc-scan codigo` also reviews, only by reading local files (no network): PKCS#12 (`.p12`/`.pfx`; the key is never exported, printed or saved; a password-protected file shows yellow "protected, could not be reviewed"), JKS/JCEKS (public certificates only; private keys are never read), PEM bundles and DER certificates, loose PEM private keys (red "private key inside the code", without showing contents), Kubernetes secrets (`tls.crt` is decoded; `tls.key` gives a red notice without showing contents) and expiry (expired: red; under 30 days: yellow).

## Known limits

- It works by text patterns and does not understand the code: it can flag mentions in comments or strings, and it does not follow variables.
- In diff mode only added lines are reported.
- A yellow dependency does not mean it is misused; it needs review.
- It is an inventory and a migration guide, not a guarantee of compliance.

## License

Apache 2.0: see `LICENSE` and `NOTICE` in this folder.
