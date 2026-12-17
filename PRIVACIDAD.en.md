# How we protect your code (English edition)

English pair of [PRIVACIDAD.md](PRIVACIDAD.md) (Spanish). The promise numbers and the automatic tests are the same in both files.

**Your code never leaves your computer.** This document explains what Tepantli does with your files, first in plain words and then in technical detail. For each promise, the automatic test that guards it is cited (`file::test`, inside `escaner/tests/`); the test `escaner/tests/test_privacidad_doc.py` checks that every cited test exists. If a promise has no test, it says so: "no test yet".

It is a draft and is not published. It is an inventory and migration plan; it is not a certification or a guarantee of legal compliance.

## In plain words

- The scanner **reads** the files of the folder you point it at and tells you where old cryptography is. It does not change them.
- Everything runs **on your computer** (or on your own server or CI). We do not upload your code or your results to any server of ours.
- By default it **sends nothing to the internet**. Only a few commands connect, and only to the server or domain you type.
- What it saves goes in a `.pqc/` folder inside your project. You can delete it whenever you want. **Note:** by default the history does NOT save the code line of the finding (only if you ask for `--incluir-fragmento`), and `.pqc/` brings its own `.gitignore`; even so, do not share it without reviewing it.
- There is no hidden telemetry or statistics.
- `pqc-scan app --aprobar` opens a screen **only on your own computer** (a local address starting with 127.) to approve or reject fixes. Other computers on your network cannot open it, it does not connect to the internet and it closes itself after a few idle minutes.
- Only a summary (which algorithm, file, line and risk level) can reach the company app, never the code, and only if your company connects its account.

## What is promised and the test that guards it

| # | Promise | Automatic test |
|---|---|---|
| 1 | Only the `red/` folder may import network libraries; the rest of the scanner cannot connect to anything. Only exception: the local screen of promise 48 (`app/servidor.py`) may use `http.server` and `socketserver` to listen inside 127.0.0.0/8 (addresses that only exist on your computer), and nothing else (modules are compared by full name: `http.client`, `urllib`, `socket` and `ssl` stay forbidden there) | `test_privacidad.py::test_sin_librerias_de_red_fuera_de_red`, `test_privacidad.py::test_modulos_de_red_por_nombre_completo`, `test_privacidad.py::test_la_excepcion_del_servidor_local_es_minima` |
| 2 | Scanning, saving history and building the dashboard open no connection, and the dashboard requests nothing from the internet | `test_privacidad.py::test_escaneo_historial_y_panel_sin_red` |
| 3 | There is no hidden telemetry or statistics | `test_privacidad.py::test_no_hay_estadisticas_escondidas` |
| 4 | No command launches `curl` or `wget` underneath to download anything | `test_privacidad.py::test_sin_curl_ni_wget_fuera_de_red` |
| 5 | The summary for the company app (`--salida-nube`) carries only rule, level, algorithm, file, line and category; never snippets or code text | `test_codigo.py::test_salida_nube_no_lleva_codigo` |
| 6 | The MCP connector does not pass the code text to the AI by default | `test_mcp.py::test_escanear_sin_codigo_por_defecto` |
| 7 | The text of the line travels only with `incluir_fragmento=true` | `test_mcp.py::test_escanear_con_fragmento_si_se_pide` |
| 8 | The MCP connector rejects paths outside the `--raiz` folder and symbolic links | `test_mcp.py::test_rechaza_rutas_fuera_de_la_raiz`, `test_mcp.py::test_rechaza_symlinks` |
| 9 | The MCP server does not use the network | `test_mcp.py::test_servidor_sin_red` |
| 10 | The resources the MCP exposes are only three and carry no code | `test_mcp_cliente.py::test_resources_solo_las_tres_uri_y_sin_codigo` |
| 11 | What the MCP saves in `.pqc/mcp/` is only the summary, with no code | `test_privacidad_doc.py::test_estado_mcp_sin_codigo` |
| 12 | `arreglar` without `--aplicar` touches no file; with `--aplicar` it keeps a backup and can be undone byte by byte | `test_migracion.py::test_sin_aplicar_no_toca_nada`, `test_migracion.py::test_aplicar_y_deshacer_byte_por_byte` |
| 13 | Without `--verificar`, `arreglar` does not use the network | `test_migracion.py::test_sin_verificar_no_hay_red` |
| 14 | `dominio` makes at most a few connections and several domains ask for confirmation | `test_dominio.py::test_maximo_dos_o_tres_conexiones`, `test_dominio.py::test_varios_sin_confirmar_es_error` |
| 15 | `red` has a target limit and asks for confirmation above 20 | `test_red.py::test_limite_objetivos_pide_confirmacion` |
| 16 | `red --lista` reviews several targets with a pause and confirmation, and a list with errors reviews nothing | `test_inventario.py::test_varios_sin_confirmar_es_error`, `test_inventario.py::test_lista_con_errores_no_revisa_nada` |
| 17 | Provider follow-up uses no network and sends no email | `test_seguimiento.py::test_sin_red_ni_correo` |
| 18 | `dominio --dns` queries over UDP the system resolver or the one you name | `test_dominio_dns.py::test_cli_dns_con_resolvedor_local` |
| 19 | By default the history, the `codigo --json` JSON, the dashboard and the app do NOT save or show the text of the code line; it is saved only with `--incluir-fragmento`, and the `.pqc/` folder brings its own `.gitignore` | `test_privacidad.py::test_el_texto_de_la_linea_no_se_guarda_por_defecto`, `test_privacidad.py::test_el_fragmento_solo_con_bandera_y_nunca_en_historial_ni_app`, `test_privacidad.py::test_pqc_crea_su_gitignore_sin_pisar_uno_existente` |
| 20 | `dominio --web` makes a single `HEAD /` request over HTTPS (headers only, no body), with no cookies or `Authorization`; without the flag it makes no request | `test_dominio_web.py::test_sin_hsts_amarillo_y_sin_cookies`, `test_dominio_web.py::test_sin_web_no_hay_peticion_http` |
| 21 | `dominio --correo` only speaks EHLO and STARTTLS with mail servers (never MAIL, RCPT, AUTH or DATA), at most 3, and without the flag there are no queries and no port 25 | `test_dominio_correo.py::test_todo_bien_menos_mlkem_es_amarillo`, `test_dominio_correo.py::test_maximo_3_mx_y_orden_por_preferencia`, `test_dominio_correo.py::test_sin_correo_no_hay_consultas_ni_puerto_25` |
| 22 | `captura` (QUIC included) only reads the pcap/pcapng file of your own capture: it opens no connection and discards application content at once (only handshake metadata is kept) | `test_captura.py::test_el_modulo_no_importa_socket`, `test_captura_quic.py::test_quic_no_importa_red`, `test_captura.py::test_flujo_de_aplicacion_se_descarta_de_inmediato` |
| 23 | `gancho`: only `gancho instalar` writes to `.git/hooks`, and the hook script uses no network (no curl or wget) | `test_gancho.py::test_el_comando_instalar_es_lo_unico_que_escribe_el_gancho`, `test_gancho.py::test_script_del_gancho_sin_red` |
| 24 | `mcp --solo-lectura` rejects any tool that writes: `aplicar` does not exist | `test_mcp_cliente.py::test_solo_lectura_anuncia_y_rechaza_aplicar` |
| 25 | `red --lista --reanudar` saves progress in a private file (0600, folder 0700) with only servers, levels and summarized findings, no keys or snippets; without `--reanudar` nothing is saved | `test_red_lista_csv.py::test_el_avance_es_privado_y_sin_datos_sensibles`, `test_red_lista_csv.py::test_sin_reanudar_no_se_guarda_nada` |
| 26 | `sbom` only reads the SBOM file you give it and uses no network | `test_sbom.py::test_sin_red` |
| 27 | `verificar-manifiesto` only reads the folder and compares SHA-256 hashes: it says what changed, is missing or is extra | `test_manifiesto.py::test_verifica_sin_cambios_cambiados_faltan_sobran` |
| 28 | `codigo --formato sarif` saves a SARIF 2.1.0 file without the code text (only rule, level, file and line) | `test_sarif.py::test_sin_texto_del_codigo` |
| 29 | `red` reviews RDP (only the X.224 connection request and the TLS hello) and FTPS (only `AUTH TLS`): it never sends a username or password | `test_red_rdp_ftps.py::test_peticion_rdp_es_la_de_ms_rdpbcgr`, `test_red_rdp_ftps.py::test_ftp_auth_tls_revisa_certificado` |
| 30 | The MCP tool `arreglos_servicios` (PostgreSQL, Redis, Postfix, Dovecot and MariaDB) only proposes the diff: it does not write, make a copy or keep a log | `test_mcp_servicios.py::test_diff_igual_que_arreglar_servicios_y_no_escribe` |
| 31 | "What changed since the last scan" (owner summary and `avance`) and the dashboard's came-back notice carry no code or external resources | `test_reportes_cambios.py::test_sin_codigo_ni_promesas_ni_precios`, `test_panel_regreso.py::test_sin_recursos_externos_ni_codigo` |
| 32 | `pqc-scan ci --plantilla` only prints the CI file (no downloads or secrets); it only writes where asked with `--salida` | `test_ci.py::test_comando_imprime_y_no_escribe`, `test_ci.py::test_sin_descargas_ni_secretos_ni_promesas`, `test_ci.py::test_salida_escribe_solo_donde_se_pide` |
| 33 | `app --zip` never packs the `.pqc/` history or code, and rejects unsafe zips | `test_app_zip.py::test_nunca_empaqueta_historial_pqc_ni_codigo`, `test_app_zip.py::test_zip_inseguro_o_sin_manifiesto` |
| 34 | The review of MQTT, AMQP and Kafka with direct TLS sends no protocol message or login | `test_red_servicios_tls.py::test_mqtt_amqp_kafka_reusan_la_revision_tls` |
| 35 | `arreglar java` and `arreglar vpn` only propose a diff and apply only with approval, with a copy and undo | `test_migracion_java.py::test_flujo_pendientes_diff_copia_aplicar_deshacer`, `test_migracion_vpn.py::test_flujo_pendientes` |
| 36 | The large dashboard and the compact US report carry no code and lose no data | `test_panel_grande.py::test_datos_una_vez_y_sin_codigo`, `test_eua_grande.py::test_json_sin_perdida_y_sin_codigo` |
| 37 | `red --desde-nmap` only reads the nmap XML you already have (it rejects DOCTYPE, ENTITY and huge files) and never runs nmap; it reviews targets with a pause and confirmation | `test_red_desde_nmap.py::test_cli_revisa_con_pausa_y_sin_correr_nmap`, `test_red_desde_nmap.py::test_xml_malicioso_se_rechaza` |
| 38 | SARIF (from `codigo --formato sarif`, the MCP tool `sarif` and the Action) carries no code text; the Action uploads it to GitHub only if you turn it on (`subir-sarif`, off by default) | `test_sarif.py::test_sin_texto_del_codigo`, `test_mcp_al_dia.py::test_sarif_sin_codigo_con_tope_y_sin_escribir`, `test_sarif.py::test_accion_input_sarif_apagado_por_defecto` |
| 39 | The MCP connector is read-only in both protocol eras (the usual `initialize` and the 2026-07-28 revision): same tools; the new ones (`plan_arreglo`, `plantilla_ci`, `sarif`, `escanear` by family) have no `aplicar`, write no files and use no network | `test_mcp_cliente.py::test_solo_lectura_anuncia_y_rechaza_aplicar`, `test_mcp_al_dia.py::test_se_listan_con_esquema_cerrado_y_sin_aplicar`, `test_mcp_al_dia.py::test_sin_red_ni_escritura_en_el_codigo`, `test_mcp_2026.py::test_ninguna_herramienta_cambia_entre_epocas`, `test_mcp_2026.py::test_sin_red_ni_escritura_en_el_servidor_moderno` |
| 40 | The CBOM (CycloneDX 1.7 by default, and 1.6) carries only locations (file and line) and never code, in either version | `test_cbom_esquema.py::test_cbom_del_codigo_no_lleva_el_texto_del_codigo` |
| 41 | The 5-minute guard: installing and seeing a real result runs without network (a socket guard blocks and logs any connection) and with a time limit | `test_cinco_minutos.py::test_la_guardia_de_sockets_bloquea_y_anota`, `test_cinco_minutos.py::test_instalar_y_ver_un_resultado_real_en_menos_de_5_minutos_sin_red` |
| 42 | `red --desde` with a kubeconfig only reads the servers and public certificates in the file, connecting to nothing; it never reads private keys, tokens or passwords | `test_red_desde_kubeconfig.py::test_cli_sin_secretos` |
| 43 | The MCP tools `tareas_pendientes` and `cuestionario` are read-only (the AI cannot mark tasks as done) and carry no code or promises | `test_mcp_tareas.py::test_tools_list_incluye_y_no_hay_forma_de_marcar_hecho`, `test_mcp_tareas.py::test_cuestionario_sin_codigo_y_sin_promesas` |
| 44 | The MCP tool `inventario_sin_red` is read-only, opens no sockets, only reads files inside `--raiz` and returns no keys, tokens or line text | `test_mcp_inventario.py::test_inventario_sin_red_ni_secretos`, `test_mcp_inventario.py::test_rutas_fuera_de_la_raiz_y_enlaces_rechazadas` |
| 45 | No network program (curl, wget, nc, ssh, scp, etc.) is launched with `subprocess` or `os.system` from outside the network folder | `test_privacidad.py::test_p9_sin_programas_de_red_en_comandos_fuera_de_red`, `test_privacidad.py::test_p9_atrapa_programas_de_red` |
| 46 | The MCP tool `comparar` is read-only (no apply parameter, also with `--solo-lectura`), opens no sockets, only reads the history inside `--raiz` (not following links outward) and returns no code text | `test_mcp_comparar.py::test_aparece_en_tools_list_tambien_en_solo_lectura`, `test_mcp_comparar.py::test_nuevos_resueltos_y_regresaron`, `test_mcp_comparar.py::test_raiz_no_deja_salir_ni_seguir_enlaces` |
| 47 | `red` and `dominio` with `--permitidos FILE` decide using the text you wrote, without resolving DNS to let a target through: what is not on the list is not contacted, and a name does not pass as an IP or a CIDR network | `test_red_permitidos.py::test_nombre_no_pasa_por_cidr_ni_ip_por_nombre`, `test_red_permitidos.py::test_red_rechaza_fuera_y_no_conecta_a_nadie`, `test_red_permitidos.py::test_dominio_dentro_fuera` |
| 48 | `app --aprobar` opens a screen only on your own computer: it listens only on a random local address inside 127.0.0.0/8 (on macOS, 127.0.0.1) and a random port (never on the network), with a session that expires after 15 idle minutes; it rejects any other `Host` name or origin, connects to nothing and resolves no names; the address with its single-use token appears only in your terminal (not saved in files or logs); approving does exactly the same as `arreglar pendientes --aplicar N` (with backup and byte-by-byte undo); rejecting only notes it; and it closes itself after a few idle minutes. **Warning, not a promise (what remains of S-05):** on Linux and Windows, another user of the same computer can see the 127.a.b.c address and open another port on that same address; if they also trick you into visiting that port within 15 minutes, they can take the session cookie. On macOS 127.0.0.1 is used and the protection there is weaker: it is pending before the Mac version. | `test_privacidad.py::test_servidor_solo_loopback`, `test_privacidad.py::test_servidor_local_solo_dentro_de_127_8`, `test_app_aprobar.py::test_s05_la_sesion_caduca_sin_uso_y_se_renueva_con_uso`, `test_app_aprobar.py::test_enlace_solo_127_puerto_al_azar_sin_reusar`, `test_app_aprobar.py::test_host_malo_403`, `test_app_aprobar.py::test_post_sin_cookie_origen_ajeno_o_sin_csrf_403`, `test_app_aprobar.py::test_la_url_solo_se_imprime_en_la_terminal`, `test_app_aprobar.py::test_aprobar_es_lo_mismo_que_aplicar`, `test_app_aprobar.py::test_deshacer_byte_a_byte_y_se_niega_si_cambio`, `test_app_aprobar.py::test_rechazar_solo_anota`, `test_app_aprobar.py::test_se_apaga_tras_minutos_sin_uso_y_suelta_el_puerto` |

## What the scanner reads

It reads the files of the folder you give it (code, dependencies, server configuration, keys and certificate stores on disk) and respects `.pqcignore`. Scanning only reads. The only thing that changes your files is `arreglar ... --aplicar` (or approving on the `app --aprobar` screen, which uses the same path), with backup and log (promises 12 and 48).

## What it saves in `.pqc/`

| File or folder | What it holds | Code? |
|---|---|---|
| `.pqc/historial/` | The results of each saved scan (`historial guardar`) | Not by default (only with `--incluir-fragmento`) |
| `.pqc/seguimiento.json` | Which providers answered or not | No |
| `.pqc/plan.json` | Stages and dates of the plan you can edit | No |
| `.pqc/arreglos.json` | Log of proposed and applied fixes | No (paths and fix numbers) |
| `.pqc/mcp/` | Last scan and proofs of the MCP connector | No, only rule, level, algorithm, file and line |
| `.pqc/dominios/` | Optional history of `dominio --historial` | No |

You can delete `.pqc/` at any time.

## Which commands use the network, and where to

Only these commands open connections, and only to what you type:

- `pqc-scan red --desde-nmap OUTPUT.xml`: reviews the servers of an nmap XML you already have, like `red --lista` (pause and confirmation); it does not run nmap (promise 37).
- `pqc-scan red --desde FILE` (Ansible inventory, `~/.ssh/config`, `known_hosts` or kubeconfig): only reads the local file (in a kubeconfig, also the `certificate-authority` and `client-certificate` with a path, only if they are inside its folder or the one you give with `--raiz`; never `client-key`) and builds the list; it connects to nothing (promises 42 and 44).
- `pqc-scan red HOST[:PORT]` and `pqc-scan red --lista FILE`: TLS, certificates, SSH, STARTTLS, RDP and FTPS of the servers you type (never username or password, promise 29). With a target limit, pause and confirmation for long lists.
- `pqc-scan dominio EXAMPLE.COM`: two connections to the domain you type (a normal one and a short probe). With `--dns`, also UDP queries to the system resolver or the one you name with `--resolvedor`. Review only your own domains or ones you have permission for.
- `pqc-scan red` also reviews services with direct TLS (MQTT, AMQP, Kafka, gRPC) with no login or protocol messages (promise 34).
- `pqc-scan dominio EXAMPLE.COM --web`: a single `HEAD /` request over HTTPS to the domain you type (promise 20).
- `pqc-scan dominio EXAMPLE.COM --correo`: 3 DNS queries (MX, MTA-STS and TLS-RPT) and, for at most 3 MX servers, one EHLO and STARTTLS conversation on port 25 (promise 21). It sends no mail.
- `pqc-scan red --lista FILE --reanudar FOLDER`: the same as `red --lista`, and it saves progress on your computer (promise 25).
- `pqc-scan arreglar tls|ssh ... --verificar DOMAIN`: after applying or copying a fix, it checks the server you type.
- `pip`, once, when installing, to download the `cryptography` library (not part of pqc-scan).

All other commands (`codigo`, `historial`, `panel`, `resumen`, `app`, `junta`, `reglas`, `proveedores`, `correos`, `seguimiento`, `pregunta`, `asistente`, `mcp`, `reporte-tecnico`, `reporte-eua`, `hoja-de-ruta`, `guia-proveedores`, `cuestionario`, `resumen-pr`, `avance`, `cbom`, `verificar-manifiesto`, `sbom`, `captura`, `gancho`, `doctor`, `ayuda`) use no network (promises 1, 2, 4, 22, 23 and 26). `captura` reads a pcap file of your own capture, `sbom` an SBOM file, `cbom` and `verificar-manifiesto` only local files and folders. `app --aprobar` does not connect to anything either: it only listens on a local 127.x.x.x address, inside your computer (promise 48).

## What your developer's AI sees through MCP

`pqc-scan mcp` runs on your computer and talks to your MCP client over standard input and output: it opens no ports (promise 9). It only works inside `--raiz` (promise 8). To your AI it passes rule, level, algorithm, file, line, explanation and fix; **the line text goes only if the tool is called with `incluir_fragmento=true`** (promises 6 and 7). With `--solo-lectura` (recommended to start) the server rejects any tool that writes (promise 24). The newer tools (`plan_arreglo`, `plantilla_ci`, `sarif`, `escanear` by family) are read-only even without that flag (promises 38 and 39). What your AI does with that information depends on your client and your AI: check their terms.

## What never leaves your computer

- Your code, your keys and your results: they are not uploaded to our servers (we do not have them).
- With the company app, and only if your company connects its account, the summary of promise 5 can leave, never the code.

## Known limitations

- The local history (`.pqc/historial/`) and the `codigo --json` JSON do NOT include the code line by default (promise 19). If you ask for `--incluir-fragmento`, the line (up to 200 characters) stays in the file and, if there is a secret there, so does it. Keep `.pqc/` out of git and review the JSON before sharing it; use `--salida-nube` for a summary without code (promise 19: no test yet).
- We do not control what your AI or your MCP client does with what it receives.
- These promises apply to the code of this repository; the test `test_privacidad.py` fails if a change breaks them.
