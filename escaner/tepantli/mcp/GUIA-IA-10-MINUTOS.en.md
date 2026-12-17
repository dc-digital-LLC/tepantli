# Fix your repo with your AI in 10 minutes

Español: [GUIA-IA-10-MINUTOS.md](GUIA-IA-10-MINUTOS.md)

Tepantli finds old cryptography (RSA, elliptic curves, SHA-1) and your AI (Claude Code, Codex, Cursor, VS Code)
makes the change. Then Tepantli re-checks and gives you the proof. Everything runs on your computer.

## Privacy first

- **Your code never leaves your computer**: the Tepantli MCP server talks to your AI over stdio, opens no ports, uses no network, and sends nothing to our servers.
- It hands your AI only a **summary** (rule, level, algorithm, file, line); code text goes only if you ask (`incluir_fragmento=true`).
- What your AI does with that afterwards is **your** decision: it is the AI you already use and it follows its own terms. Read them.
- With `--solo-lectura` (read-only) the server writes nothing; it only proposes.

## Minute 0-2: install

```bash
bash instalar.sh pruebas/demo/tienda      # installs and scans the demo (one command)
```

More detail: `escaner/LEEME-instalar.en.md`. Check with `pqc-scan --help`.

## Minute 2-5: connect your AI

The server is `pqc-scan mcp --raiz . --solo-lectura`. Each client registers it differently. Sources and dates: the catalog
`escaner/tepantli/mcp/clientes.py` (see also `LEEME.md`).

| Client | Where and how | Status |
|---|---|---|
| Claude Code | `claude mcp add pqc-scan -- pqc-scan mcp --raiz . --solo-lectura`, or `.mcp.json` with `mcpServers` | Source: code.claude.com/docs/en/mcp (2026-12-11). The `--transport stdio` flag: to be confirmed |
| Codex CLI | `~/.codex/config.toml` or `.codex/config.toml`, table `[mcp_servers.pqc-scan]` with `command` and `args`; or `codex mcp add pqc-scan -- pqc-scan mcp --raiz . --solo-lectura` | Source: developers.openai.com/codex/mcp (2026-12-11). Not tested with Codex installed |
| Cursor | `.cursor/mcp.json` with `mcpServers` | **To be confirmed**: the official page could not be read (2026-12-17: `cursor.com` could not be reached from this session; earlier it redirected elsewhere) |
| VS Code | `.vscode/mcp.json` with root `servers`, `"type": "stdio"` and `${workspaceFolder}` | Source: code.visualstudio.com/docs/agents/reference/mcp-configuration (2026-12-09). Copilot's move to `.mcp.json`: to be confirmed |

Ready examples (copy the one for your client):

Claude Code (`.mcp.json`):

```json
{ "mcpServers": { "pqc-scan": { "command": "pqc-scan", "args": ["mcp", "--raiz", ".", "--solo-lectura"] } } }
```

Codex (`.codex/config.toml`):

```toml
[mcp_servers.pqc-scan]
command = "pqc-scan"
args = ["mcp", "--raiz", ".", "--solo-lectura"]
```

Cursor (to be confirmed): the same JSON as Claude Code in `.cursor/mcp.json`.

VS Code (`.vscode/mcp.json`):

```json
{ "servers": { "pqc-scan": { "type": "stdio", "command": "pqc-scan", "args": ["mcp", "--raiz", "${workspaceFolder}", "--solo-lectura"] } } }
```

Your client will ask you to approve the server the first time. Approve only if you recognize the command.

## Minute 5-10: the loop scan, fix, re-check, proof

Work on a **copy** of the demo (the demo is made up and weak on purpose):

```bash
cp -r pruebas/demo/tienda /tmp/tienda && cd /tmp/tienda
```

1. **Scan**: tool `escanear`. On the demo it gives 13 findings: 8 red, 5 yellow, red traffic light.
2. **Fix**: your AI edits. Two examples from the demo:
   - `app/pagos.py` line 14: `hashlib.sha1` to `hashlib.sha256` (rule `PQC-SHA1-001`).
   - `infra/nginx.conf`: `arreglar_tls` proposes (diff) dropping TLS 1.0/1.1 and adding the hybrid group `X25519MLKEM768`; with your approval, `aplicar=true` writes it with a backup.
   - The RSA in `pagos.py` is not fixed by going from 2048 to 3072: it stays red. Ask to change the algorithm (ML-DSA), not the size.
3. **Re-check**: tool `reverificar`. It compares with the previous scan: fixed, still there, new.
4. **The proof**: `reverificar` returns a JSON with date, before/after counts and a SHA-256 fingerprint, and saves it in `.pqc/mcp/pruebas/`. On the demo, after the two fixes: red 8 to 5, 4 fixed. The proof is **not a certification** and does not guarantee legal compliance.

An automatic, network-free test repeats this: `escaner/tests/test_mcp_guia_ciclo.py`.

## 5 example prompts

1. "Use pqc-scan to scan this project and tell me how many red findings there are. Do not change anything yet."
2. "Explain finding `PQC-SHA1-001` in `app/pagos.py` as if I were not an expert, using `explicar_hallazgo`."
3. "With `sugerir_cambio`, propose the fix for the first red in `app/pagos.py`, show me the diff and wait for my approval."
4. "Use `arreglar_tls` to propose the fix for `infra/nginx.conf` (do not apply). If it looks good I will tell you and you apply it."
5. "Re-check with `reverificar` and show me what was fixed, what remains and the proof. Summarize it for the owner in two sentences."

There is also the MCP prompt `migrar-proyecto` (runs the whole loop and waits for your approval) and `explicar-al-dueno`.

## New tools (round 35, O-061)

Besides the cycle, your AI can call these six (all local, no network, and none returns the text of your code):

| Tool | What for | Writes |
|---|---|---|
| `delta_puntaje` | How much the risk score went up or down (red 3, yellow 1; lower is better) between the last two scans in the history | No |
| `certificados_por_vencer(dias)` | Project certificates already expired or expiring in `dias` days or fewer | No |
| `objetos_por_hallazgo(regla)` | Which files and objects each rule touches, to split the work | No |
| `ejemplos_arreglo(regla or consulta)` | Before and after examples from the built-in recipes | No |
| `paquete_triaje` | The red and yellow findings with a stable id so they can be classified | No |
| `aplicar_triaje` | The AI **annotates** a verdict (`confirmado`, `probable_falso_positivo`, `revisar_a_mano`) and a short note in `.pqc/mcp/triaje.json` | Only that note |

`aplicar_triaje` **never hides or deletes** a finding: the traffic light and the counts do not change, and it does not exist with `--solo-lectura`.
Only the owner decides to stop counting something. There is also a skill for Claude Code, `skills/tepantli-migrar/SKILL.en.md`
(local draft, not published): keys first, then signatures, and remove the classical ones only after measuring.

## Honest limits

- Tepantli does not change code by itself: your AI does, with your approval.
- Moving from RSA/ECC to ML-KEM/ML-DSA often needs library changes and tests in your app; review every diff.
- Cursor's format and parts of Codex/VS Code: see "to be confirmed" above.
