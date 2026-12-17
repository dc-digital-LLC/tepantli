# Arregla tu repo con tu IA en 10 minutos

English: [GUIA-IA-10-MINUTOS.en.md](GUIA-IA-10-MINUTOS.en.md)

Tepantli encuentra la criptografía vieja (RSA, curvas elípticas, SHA-1) y tu IA (Claude Code, Codex, Cursor, VS Code)
hace el cambio. Luego Tepantli vuelve a revisar y te da la prueba. Todo corre en tu computadora.

## Privacidad primero

- **Tu código nunca sale de tu computadora**: el servidor MCP de Tepantli habla con tu IA por stdio, no abre puertos ni usa la red, y no manda nada a nuestros servidores.
- A tu IA solo le pasa **resumen** (regla, nivel, algoritmo, archivo, línea); el texto del código solo va si tú lo pides (`incluir_fragmento=true`).
- Lo que tu IA hace después con eso lo decide **tú**: es la IA que ya usas y se rige por sus propias condiciones. Revísalas.
- Con `--solo-lectura` el servidor no escribe nada; solo propone.

## Minuto 0-2: instala

```bash
bash instalar.sh pruebas/demo/tienda      # instala y escanea la demo (un solo comando)
```

Más detalle: `escaner/LEEME-instalar.md`. Comprueba con `pqc-scan --help`.

## Minuto 2-5: conecta tu IA

El servidor es `pqc-scan mcp --raiz . --solo-lectura`. Cada cliente lo registra distinto. Fuentes y fechas: el catálogo
`escaner/tepantli/mcp/clientes.py` (ver también `LEEME.md`).

| Cliente | Dónde y cómo | Estado |
|---|---|---|
| Claude Code | `claude mcp add pqc-scan -- pqc-scan mcp --raiz . --solo-lectura`, o `.mcp.json` con `mcpServers` | Fuente: code.claude.com/docs/en/mcp (2026-12-11). La bandera `--transport stdio`: por confirmar |
| Codex CLI | `~/.codex/config.toml` o `.codex/config.toml`, tabla `[mcp_servers.pqc-scan]` con `command` y `args`; o `codex mcp add pqc-scan -- pqc-scan mcp --raiz . --solo-lectura` | Fuente: developers.openai.com/codex/mcp (2026-12-11). Sin probar con Codex instalado |
| Cursor | `.cursor/mcp.json` con `mcpServers` | **Por confirmar**: la página oficial no se pudo leer (2026-12-17: `cursor.com` no se pudo abrir desde esta sesión; antes redirigía a otro sitio) |
| VS Code | `.vscode/mcp.json` con raíz `servers`, `"type": "stdio"` y `${workspaceFolder}` | Fuente: code.visualstudio.com/docs/agents/reference/mcp-configuration (2026-12-09). El cambio de Copilot a `.mcp.json`: por confirmar |

Ejemplos listos (copia el de tu cliente):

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

Cursor (por confirmar): el mismo JSON de Claude Code en `.cursor/mcp.json`.

VS Code (`.vscode/mcp.json`):

```json
{ "servers": { "pqc-scan": { "type": "stdio", "command": "pqc-scan", "args": ["mcp", "--raiz", "${workspaceFolder}", "--solo-lectura"] } } }
```

Tu cliente te pedirá aprobar el servidor la primera vez. Apruébalo solo si reconoces el comando.

## Minuto 5-10: el ciclo escanear, arreglar, volver a revisar, prueba

Trabaja sobre una **copia** de la demo (la demo es inventada y débil a propósito):

```bash
cp -r pruebas/demo/tienda /tmp/tienda && cd /tmp/tienda
```

1. **Escanear**: herramienta `escanear`. En la demo da 13 hallazgos: 8 rojos, 5 amarillos, semáforo rojo.
2. **Arreglar**: tu IA edita. Dos ejemplos de la demo:
   - `app/pagos.py` línea 14: `hashlib.sha1` por `hashlib.sha256` (regla `PQC-SHA1-001`).
   - `infra/nginx.conf`: `arreglar_tls` propone (diff) quitar TLS 1.0/1.1 y poner el grupo híbrido `X25519MLKEM768`; con tu aprobación, `aplicar=true` lo escribe con respaldo.
   - RSA de `pagos.py` no se arregla subiendo de 2048 a 3072: sigue en rojo. Pide cambiar el algoritmo (ML-DSA), no el tamaño.
3. **Volver a revisar**: herramienta `reverificar`. Compara con el escaneo anterior: arreglados, siguen, nuevos.
4. **La prueba**: `reverificar` devuelve un JSON con fecha, conteos antes/ahora y huella SHA-256, y lo guarda en `.pqc/mcp/pruebas/`. En la demo, tras los dos arreglos: rojos 8 a 5, 4 arreglados. La prueba **no es una certificación** ni garantiza cumplimiento legal.

Esto mismo lo repite una prueba automática sin red: `escaner/tests/test_mcp_guia_ciclo.py`.

## 5 indicaciones (prompts) de ejemplo

1. "Usa pqc-scan para escanear este proyecto y dime cuántos hallazgos rojos hay. No cambies nada todavía."
2. "Explícame el hallazgo `PQC-SHA1-001` de `app/pagos.py` como si yo no fuera experto, con `explicar_hallazgo`."
3. "Con `sugerir_cambio`, propón el cambio del primer rojo en `app/pagos.py`, enséñame el diff y espera mi aprobación."
4. "Propón con `arreglar_tls` el arreglo de `infra/nginx.conf` (sin aplicar). Si me parece bien, te digo y lo aplicas."
5. "Vuelve a revisar con `reverificar` y enséñame qué se arregló, qué sigue y la prueba. Resúmelo para el dueño en dos frases."

También hay el prompt MCP `migrar-proyecto` (hace todo el ciclo y espera tu aprobación) y `explicar-al-dueno`.

## Herramientas nuevas (ronda 35, O-061)

Además del ciclo, tu IA puede llamar estas seis (todas locales, sin red y sin devolver el texto de tu código):

| Herramienta | Para qué | Escribe |
|---|---|---|
| `delta_puntaje` | Cuánto subió o bajó el puntaje de riesgo (rojo 3, amarillo 1; menos es mejor) entre los dos últimos escaneos del historial | No |
| `certificados_por_vencer(dias)` | Certificados del proyecto ya vencidos o que vencen en `dias` días o menos | No |
| `objetos_por_hallazgo(regla)` | Qué archivos y objetos toca cada regla, para repartir el trabajo | No |
| `ejemplos_arreglo(regla o consulta)` | Ejemplos de antes y después de las recetas integradas | No |
| `paquete_triaje` | Los hallazgos rojos y amarillos con un id estable para clasificarlos | No |
| `aplicar_triaje` | La IA **anota** veredicto (`confirmado`, `probable_falso_positivo`, `revisar_a_mano`) y una nota corta en `.pqc/mcp/triaje.json` | Solo esa nota |

`aplicar_triaje` **nunca oculta ni borra** un hallazgo: el semáforo y los conteos no cambian, y no existe con `--solo-lectura`.
Dejar de contar algo lo decide solo el dueño. Hay también una skill para Claude Code, `skills/tepantli-migrar/SKILL.md`
(borrador local, sin publicar): llaves primero, luego firmas y quitar lo clásico solo después de medir.

## Límites honestos

- Tepantli no cambia código por sí mismo: lo hace tu IA, con tu aprobación.
- Cambios de RSA/ECC a ML-KEM/ML-DSA suelen necesitar cambios de librería y pruebas de tu app; revisa cada diff.
- Formatos de Cursor y partes de Codex/VS Code: ver "por confirmar" arriba.
