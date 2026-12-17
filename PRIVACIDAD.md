# Cómo protegemos tu código

**Tu código nunca sale de tu computadora.** Este documento explica qué hace Tepantli con tus archivos, primero en palabras sencillas y luego con detalle técnico. Para cada promesa se cita la prueba automática que la vigila (`archivo::prueba`, dentro de `escaner/tests/`); la prueba `escaner/tests/test_privacidad_doc.py` comprueba que cada prueba citada existe. Si una promesa no tiene prueba, lo dice: "sin prueba todavía".

Es un borrador y no está publicado. Es inventario y plan de migración; no es una certificación ni garantía de cumplimiento legal.

## En palabras sencillas

- El escáner **lee** los archivos de la carpeta que le indicas y te dice dónde hay criptografía vieja. No los cambia.
- Todo corre **en tu computadora** (o en tu propio servidor o CI). No subimos tu código ni tus resultados a ningún servidor nuestro.
- Por defecto **no manda nada a internet**. Solo unos pocos comandos se conectan, y solo al servidor o dominio que tú escribes.
- Lo que guarda lo guarda en una carpeta `.pqc/` dentro de tu proyecto. Tú la puedes borrar cuando quieras. **Ojo:** por defecto el historial NO guarda la línea de código del hallazgo (solo si pides `--incluir-fragmento`), y `.pqc/` trae su propio `.gitignore`; aun así no la compartas sin revisarla.
- No hay telemetría ni estadísticas escondidas.
- `pqc-scan app --aprobar` abre una pantalla **solo en tu propia computadora** (una dirección local que empieza con 127.) para aprobar o rechazar arreglos. Otras computadoras de tu red no la pueden abrir, no se conecta a internet y se cierra sola tras unos minutos sin uso.
- A la app de paga solo puede salir un resumen (qué algoritmo, archivo, línea y nivel de riesgo), nunca el código, y solo si tu empresa conecta su cuenta.

## Lo que se promete y la prueba que lo vigila

| # | Promesa | Prueba automática |
|---|---|---|
| 1 | Solo la carpeta `red/` puede importar librerías de red; el resto del escáner no puede conectarse a nada. Única excepción: la pantalla local de la promesa 48 (`app/servidor.py`) puede usar `http.server` y `socketserver` para escuchar dentro de 127.0.0.0/8 (direcciones que solo existen en tu computadora), y nada más (los módulos se comparan por su nombre completo: `http.client`, `urllib`, `socket` o `ssl` siguen prohibidos ahí) | `test_privacidad.py::test_sin_librerias_de_red_fuera_de_red`, `test_privacidad.py::test_modulos_de_red_por_nombre_completo`, `test_privacidad.py::test_la_excepcion_del_servidor_local_es_minima` |
| 2 | Escanear, guardar el historial y armar el panel no abren ninguna conexión, y el panel no pide nada a internet | `test_privacidad.py::test_escaneo_historial_y_panel_sin_red` |
| 3 | No hay telemetría ni estadísticas escondidas | `test_privacidad.py::test_no_hay_estadisticas_escondidas` |
| 4 | Ningún comando lanza `curl` ni `wget` por debajo para descargar algo | `test_privacidad.py::test_sin_curl_ni_wget_fuera_de_red` |
| 5 | El resumen para la app de paga (`--salida-nube`) lleva solo regla, nivel, algoritmo, archivo, línea y categoría; nunca fragmentos ni texto del código | `test_codigo.py::test_salida_nube_no_lleva_codigo` |
| 6 | El conector MCP no pasa el texto del código a la IA por defecto | `test_mcp.py::test_escanear_sin_codigo_por_defecto` |
| 7 | Solo con `incluir_fragmento=true` viaja el texto de la línea | `test_mcp.py::test_escanear_con_fragmento_si_se_pide` |
| 8 | El conector MCP rechaza rutas fuera de la carpeta `--raiz` y enlaces simbólicos | `test_mcp.py::test_rechaza_rutas_fuera_de_la_raiz`, `test_mcp.py::test_rechaza_symlinks` |
| 9 | El servidor MCP no usa la red | `test_mcp.py::test_servidor_sin_red` |
| 10 | Los recursos que expone el MCP son solo tres y sin código | `test_mcp_cliente.py::test_resources_solo_las_tres_uri_y_sin_codigo` |
| 11 | Lo que el MCP guarda en `.pqc/mcp/` es solo el resumen, sin código | `test_privacidad_doc.py::test_estado_mcp_sin_codigo` |
| 12 | `arreglar` sin `--aplicar` no toca ningún archivo; con `--aplicar` guarda respaldo y se puede deshacer byte por byte | `test_migracion.py::test_sin_aplicar_no_toca_nada`, `test_migracion.py::test_aplicar_y_deshacer_byte_por_byte` |
| 13 | Sin `--verificar`, `arreglar` no usa la red | `test_migracion.py::test_sin_verificar_no_hay_red` |
| 14 | `dominio` hace como máximo unas pocas conexiones y varios dominios piden confirmación | `test_dominio.py::test_maximo_dos_o_tres_conexiones`, `test_dominio.py::test_varios_sin_confirmar_es_error` |
| 15 | `red` tiene límite de objetivos y pide confirmación para pasar de 20 | `test_red.py::test_limite_objetivos_pide_confirmacion` |
| 16 | `red --lista` revisa varios objetivos con pausa y confirmación, y una lista con errores no revisa nada | `test_inventario.py::test_varios_sin_confirmar_es_error`, `test_inventario.py::test_lista_con_errores_no_revisa_nada` |
| 17 | El seguimiento de proveedores no usa red ni manda correos | `test_seguimiento.py::test_sin_red_ni_correo` |
| 18 | `dominio --dns` consulta por UDP al resolvedor del sistema o al que indiques | `test_dominio_dns.py::test_cli_dns_con_resolvedor_local` |
| 19 | Por defecto el historial, el JSON de `codigo --json`, el panel y la app NO guardan ni muestran el texto de la línea de código; solo con `--incluir-fragmento` se guarda, y la carpeta `.pqc/` trae su propio `.gitignore` | `test_privacidad.py::test_el_texto_de_la_linea_no_se_guarda_por_defecto`, `test_privacidad.py::test_el_fragmento_solo_con_bandera_y_nunca_en_historial_ni_app`, `test_privacidad.py::test_pqc_crea_su_gitignore_sin_pisar_uno_existente` |
| 20 | `dominio --web` hace una sola petición `HEAD /` por HTTPS (solo cabeceras, sin cuerpo), sin cookies ni `Authorization`; sin la bandera no hace ninguna petición | `test_dominio_web.py::test_sin_hsts_amarillo_y_sin_cookies`, `test_dominio_web.py::test_sin_web_no_hay_peticion_http` |
| 21 | `dominio --correo` solo habla EHLO y STARTTLS con los servidores de correo (nunca MAIL, RCPT, AUTH ni DATA), con un máximo de 3, y sin la bandera no hay consultas ni puerto 25 | `test_dominio_correo.py::test_todo_bien_menos_mlkem_es_amarillo`, `test_dominio_correo.py::test_maximo_3_mx_y_orden_por_preferencia`, `test_dominio_correo.py::test_sin_correo_no_hay_consultas_ni_puerto_25` |
| 22 | `captura` (incluido QUIC) solo lee el archivo pcap/pcapng de tu propia captura: no abre conexiones y descarta el contenido de la aplicación al instante (solo se guardan metadatos del saludo) | `test_captura.py::test_el_modulo_no_importa_socket`, `test_captura_quic.py::test_quic_no_importa_red`, `test_captura.py::test_flujo_de_aplicacion_se_descarta_de_inmediato` |
| 23 | `gancho`: solo `gancho instalar` escribe en `.git/hooks`, y el script del gancho no usa la red (no usa curl ni wget) | `test_gancho.py::test_el_comando_instalar_es_lo_unico_que_escribe_el_gancho`, `test_gancho.py::test_script_del_gancho_sin_red` |
| 24 | `mcp --solo-lectura` rechaza cualquier herramienta que escriba: `aplicar` no existe | `test_mcp_cliente.py::test_solo_lectura_anuncia_y_rechaza_aplicar` |
| 25 | `red --lista --reanudar` guarda el avance en un archivo privado (0600, carpeta 0700) con solo servidores, niveles y hallazgos resumidos, sin llaves ni fragmentos; sin `--reanudar` no se guarda nada | `test_red_lista_csv.py::test_el_avance_es_privado_y_sin_datos_sensibles`, `test_red_lista_csv.py::test_sin_reanudar_no_se_guarda_nada` |
| 26 | `sbom` solo lee el archivo SBOM que le das y no usa la red | `test_sbom.py::test_sin_red` |
| 27 | `verificar-manifiesto` solo lee la carpeta y compara huellas SHA-256: dice qué cambió, falta o sobra | `test_manifiesto.py::test_verifica_sin_cambios_cambiados_faltan_sobran` |
| 28 | `codigo --formato sarif` guarda un archivo SARIF 2.1.0 sin el texto del código (solo regla, nivel, archivo y línea) | `test_sarif.py::test_sin_texto_del_codigo` |
| 29 | `red` revisa RDP (solo la petición de conexión X.224 y el saludo TLS) y FTPS (solo `AUTH TLS`): nunca manda usuario ni contraseña | `test_red_rdp_ftps.py::test_peticion_rdp_es_la_de_ms_rdpbcgr`, `test_red_rdp_ftps.py::test_ftp_auth_tls_revisa_certificado` |
| 30 | La herramienta MCP `arreglos_servicios` (PostgreSQL, Redis, Postfix, Dovecot y MariaDB) solo propone el diff: no escribe, no hace copia ni registro | `test_mcp_servicios.py::test_diff_igual_que_arreglar_servicios_y_no_escribe` |
| 31 | «Qué cambió desde el último escaneo» (resumen del dueño y `avance`) y el aviso de regreso del panel no llevan código ni recursos externos | `test_reportes_cambios.py::test_sin_codigo_ni_promesas_ni_precios`, `test_panel_regreso.py::test_sin_recursos_externos_ni_codigo` |
| 32 | `pqc-scan ci --plantilla` solo imprime el archivo de CI (sin descargas ni secretos); solo escribe donde se pide con `--salida` | `test_ci.py::test_comando_imprime_y_no_escribe`, `test_ci.py::test_sin_descargas_ni_secretos_ni_promesas`, `test_ci.py::test_salida_escribe_solo_donde_se_pide` |
| 33 | `app --zip` nunca empaqueta el historial `.pqc/` ni código, y rechaza zips inseguros | `test_app_zip.py::test_nunca_empaqueta_historial_pqc_ni_codigo`, `test_app_zip.py::test_zip_inseguro_o_sin_manifiesto` |
| 34 | La revisión de MQTT, AMQP y Kafka con TLS directo no manda ningún mensaje del protocolo ni login | `test_red_servicios_tls.py::test_mqtt_amqp_kafka_reusan_la_revision_tls` |
| 35 | `arreglar java` y `arreglar vpn` solo proponen un diff y aplican solo con aprobación, con copia y deshacer | `test_migracion_java.py::test_flujo_pendientes_diff_copia_aplicar_deshacer`, `test_migracion_vpn.py::test_flujo_pendientes` |
| 36 | El panel grande y el reporte EUA compacto no llevan código y no pierden datos | `test_panel_grande.py::test_datos_una_vez_y_sin_codigo`, `test_eua_grande.py::test_json_sin_perdida_y_sin_codigo` |
| 37 | `red --desde-nmap` solo lee el XML de nmap que ya tienes (rechaza DOCTYPE y ENTITY y archivos enormes) y nunca corre nmap; revisa los objetivos con pausa y confirmación | `test_red_desde_nmap.py::test_cli_revisa_con_pausa_y_sin_correr_nmap`, `test_red_desde_nmap.py::test_xml_malicioso_se_rechaza` |
| 38 | El SARIF (por `codigo --formato sarif`, por la herramienta MCP `sarif` y por la Action) no lleva el texto del código; la Action solo lo sube a GitHub si lo prendes (`subir-sarif`, apagado por defecto) | `test_sarif.py::test_sin_texto_del_codigo`, `test_mcp_al_dia.py::test_sarif_sin_codigo_con_tope_y_sin_escribir`, `test_sarif.py::test_accion_input_sarif_apagado_por_defecto` |
| 39 | El conector MCP es de solo lectura en las dos épocas del protocolo (el `initialize` de siempre y la revisión 2026-07-28): son las mismas herramientas, las nuevas (`plan_arreglo`, `plantilla_ci`, `sarif`, `escanear` por familia) no tienen `aplicar`, no escriben archivos y no usan la red | `test_mcp_cliente.py::test_solo_lectura_anuncia_y_rechaza_aplicar`, `test_mcp_al_dia.py::test_se_listan_con_esquema_cerrado_y_sin_aplicar`, `test_mcp_al_dia.py::test_sin_red_ni_escritura_en_el_codigo`, `test_mcp_2026.py::test_ninguna_herramienta_cambia_entre_epocas`, `test_mcp_2026.py::test_sin_red_ni_escritura_en_el_servidor_moderno` |
| 40 | El CBOM (CycloneDX 1.7 por defecto y 1.6) lleva solo ubicaciones (archivo y línea) y nunca código, en cualquiera de las dos versiones | `test_cbom_esquema.py::test_cbom_del_codigo_no_lleva_el_texto_del_codigo` |
| 41 | La guardia de los 5 minutos: instalar y ver un resultado real corre sin red (una guardia de sockets bloquea y anota cualquier conexión) y con tope de tiempo | `test_cinco_minutos.py::test_la_guardia_de_sockets_bloquea_y_anota`, `test_cinco_minutos.py::test_instalar_y_ver_un_resultado_real_en_menos_de_5_minutos_sin_red` |
| 42 | `red --desde` con un kubeconfig solo lee los servidores y los certificados públicos del archivo, sin conectarse a nada; nunca lee llaves privadas, tokens ni contraseñas | `test_red_desde_kubeconfig.py::test_cli_sin_secretos` |
| 43 | Las herramientas MCP `tareas_pendientes` y `cuestionario` son de solo lectura (la IA no puede marcar tareas como hechas) y no llevan código ni promesas | `test_mcp_tareas.py::test_tools_list_incluye_y_no_hay_forma_de_marcar_hecho`, `test_mcp_tareas.py::test_cuestionario_sin_codigo_y_sin_promesas` |
| 44 | La herramienta MCP `inventario_sin_red` es de solo lectura, no abre sockets, solo lee archivos dentro de `--raiz` y no devuelve llaves, tokens ni el texto de las líneas | `test_mcp_inventario.py::test_inventario_sin_red_ni_secretos`, `test_mcp_inventario.py::test_rutas_fuera_de_la_raiz_y_enlaces_rechazadas` |
| 45 | Ningún programa de red (curl, wget, nc, ssh, scp, etc.) se lanza con `subprocess` u `os.system` desde fuera de la carpeta de red | `test_privacidad.py::test_p9_sin_programas_de_red_en_comandos_fuera_de_red`, `test_privacidad.py::test_p9_atrapa_programas_de_red` |
| 46 | La herramienta MCP `comparar` es de solo lectura (sin parámetro de aplicar, también con `--solo-lectura`), no abre sockets, solo lee el historial dentro de `--raiz` (sin seguir enlaces hacia fuera) y no devuelve el texto del código | `test_mcp_comparar.py::test_aparece_en_tools_list_tambien_en_solo_lectura`, `test_mcp_comparar.py::test_nuevos_resueltos_y_regresaron`, `test_mcp_comparar.py::test_raiz_no_deja_salir_ni_seguir_enlaces` |
| 47 | `red` y `dominio` con `--permitidos ARCHIVO` deciden con el texto que escribiste, sin resolver DNS para dejar pasar un objetivo: lo que no está en la lista no se conecta, y un nombre no pasa por una IP ni por una red CIDR | `test_red_permitidos.py::test_nombre_no_pasa_por_cidr_ni_ip_por_nombre`, `test_red_permitidos.py::test_red_rechaza_fuera_y_no_conecta_a_nadie`, `test_red_permitidos.py::test_dominio_dentro_fuera` |
| 48 | `app --aprobar` abre una pantalla solo en tu propia computadora: escucha únicamente en una dirección local al azar dentro de 127.0.0.0/8 (en macOS, 127.0.0.1) y en un puerto al azar (nunca en la red), con una sesión que caduca a los 15 minutos sin uso, rechaza cualquier otro nombre de `Host` u origen, no se conecta a nada ni resuelve nombres, la dirección con su token de un solo uso solo sale en tu terminal (no se guarda en archivos ni bitácoras), aprobar hace exactamente lo mismo que `arreglar pendientes --aplicar N` (con respaldo y deshacer byte por byte), rechazar solo lo anota, y se cierra sola tras unos minutos sin uso. **Advertencia, no es promesa (lo que queda de S-05):** en Linux y Windows, otro usuario de la misma computadora puede ver la dirección 127.a.b.c y abrir otro puerto en esa misma dirección; si además te engaña para que visites ese puerto en menos de 15 minutos, puede llevarse la cookie de la sesión. En macOS se usa 127.0.0.1 y ahí la protección es menor: queda pendiente antes de la versión para Mac. *Warning, not a promise (what remains of S-05): on Linux and Windows, another user of the same computer can see the 127.a.b.c address and open another port on that same address; if they also trick you into visiting that port within 15 minutes, they can take the session cookie. On macOS 127.0.0.1 is used and the protection there is weaker: it is pending before the Mac version.* | `test_privacidad.py::test_servidor_solo_loopback`, `test_privacidad.py::test_servidor_local_solo_dentro_de_127_8`, `test_app_aprobar.py::test_s05_la_sesion_caduca_sin_uso_y_se_renueva_con_uso`, `test_app_aprobar.py::test_enlace_solo_127_puerto_al_azar_sin_reusar`, `test_app_aprobar.py::test_host_malo_403`, `test_app_aprobar.py::test_post_sin_cookie_origen_ajeno_o_sin_csrf_403`, `test_app_aprobar.py::test_la_url_solo_se_imprime_en_la_terminal`, `test_app_aprobar.py::test_aprobar_es_lo_mismo_que_aplicar`, `test_app_aprobar.py::test_deshacer_byte_a_byte_y_se_niega_si_cambio`, `test_app_aprobar.py::test_rechazar_solo_anota`, `test_app_aprobar.py::test_se_apaga_tras_minutos_sin_uso_y_suelta_el_puerto` |

## Qué lee el escáner

Lee los archivos de la carpeta que le das (código, dependencias, configuración de servidores, llaves y almacenes de certificados en disco) y respeta `.pqcignore`. Escanear solo lee. Lo único que cambia tus archivos es `arreglar ... --aplicar` (o aprobar en la pantalla `app --aprobar`, que usa el mismo camino), con respaldo y registro (promesas 12 y 48).

## Qué guarda en `.pqc/`

| Archivo o carpeta | Qué contiene | ¿Código? |
|---|---|---|
| `.pqc/historial/` | Los resultados de cada escaneo guardado (`historial guardar`) | Por defecto no (solo con `--incluir-fragmento`) |
| `.pqc/seguimiento.json` | Qué proveedores contestaron o no | No |
| `.pqc/plan.json` | Etapas y fechas del plan que tú puedes editar | No |
| `.pqc/arreglos.json` | Registro de arreglos propuestos y aplicados | No (rutas y números de arreglo) |
| `.pqc/mcp/` | Último escaneo y las pruebas del conector MCP | No, solo regla, nivel, algoritmo, archivo y línea |
| `.pqc/dominios/` | Historial opcional de `dominio --historial` | No |

Puedes borrar `.pqc/` en cualquier momento.

## Qué comandos usan la red, y hacia dónde

Solo estos comandos abren conexiones, y solo hacia lo que tú escribes:

- `pqc-scan red --desde-nmap SALIDA.xml`: revisa los servidores de un XML de nmap que ya tienes, como `red --lista` (pausa y confirmación); no corre nmap (promesa 37).
- `pqc-scan red --desde ARCHIVO` (inventario de Ansible, `~/.ssh/config`, `known_hosts` o kubeconfig): solo lee el archivo local (y, en un kubeconfig, el `certificate-authority` y el `client-certificate` con ruta solo si están dentro de su carpeta, o de la que indiques con `--raiz`; nunca `client-key`) y arma la lista; no se conecta a nada (promesas 42 y 44).
- `pqc-scan red HOST[:PUERTO]` y `pqc-scan red --lista ARCHIVO`: TLS, certificados, SSH, STARTTLS, RDP y FTPS de los servidores que escribes (nunca usuario ni contraseña, promesa 29). Con límite de objetivos, pausa y confirmación para listas largas.
- `pqc-scan dominio EJEMPLO.COM`: dos conexiones al dominio que escribes (una normal y una sonda corta). Con `--dns`, además, consultas UDP al resolvedor del sistema o al que indiques con `--resolvedor`. Revisa solo dominios tuyos o con permiso de su dueño.
- `pqc-scan red` también revisa servicios con TLS directo (MQTT, AMQP, Kafka, gRPC) sin login ni mensajes del protocolo (promesa 34).
- `pqc-scan dominio EJEMPLO.COM --web`: una sola petición `HEAD /` por HTTPS al dominio que escribes (promesa 20).
- `pqc-scan dominio EJEMPLO.COM --correo`: 3 consultas DNS (MX, MTA-STS y TLS-RPT) y, para como máximo 3 servidores MX, una conversación EHLO y STARTTLS en el puerto 25 (promesa 21). No manda correo.
- `pqc-scan red --lista ARCHIVO --reanudar CARPETA`: lo mismo que `red --lista`, y guarda el avance en tu computadora (promesa 25).
- `pqc-scan arreglar tls|ssh ... --verificar DOMINIO`: después de aplicar o copiar un arreglo, comprueba el servidor que escribes.
- `pip`, una sola vez, al instalar, para bajar la librería `cryptography` (no es parte de pqc-scan).

Todos los demás comandos (`codigo`, `historial`, `panel`, `resumen`, `app`, `junta`, `reglas`, `proveedores`, `correos`, `seguimiento`, `pregunta`, `asistente`, `mcp`, `reporte-tecnico`, `reporte-eua`, `hoja-de-ruta`, `guia-proveedores`, `cuestionario`, `resumen-pr`, `avance`, `cbom`, `verificar-manifiesto`, `sbom`, `captura`, `gancho`, `doctor`, `ayuda`) no usan la red (promesas 1, 2, 4, 22, 23 y 26). `captura` lee un archivo pcap de tu propia captura, `sbom` un archivo SBOM, `cbom` y `verificar-manifiesto` solo archivos y carpetas locales. `app --aprobar` tampoco se conecta a nada: solo escucha en una dirección local 127.x.x.x, dentro de tu computadora (promesa 48).

## Qué ve la IA del programador por MCP

`pqc-scan mcp` corre en tu computadora y habla con tu cliente MCP por entrada y salida estándar: no abre puertos (promesa 9). Solo trabaja dentro de `--raiz` (promesa 8). A tu IA le pasa regla, nivel, algoritmo, archivo, línea, explicación y arreglo; **el texto de la línea solo va si la herramienta se llama con `incluir_fragmento=true`** (promesas 6 y 7). Con `--solo-lectura` (recomendado para empezar) el servidor rechaza cualquier herramienta que escriba (promesa 24). Las herramientas nuevas (`plan_arreglo`, `plantilla_ci`, `sarif`, `escanear` por familia) son de solo lectura también sin esa bandera (promesas 38 y 39). Lo que tu IA haga con esa información depende de tu cliente y de tu IA: revisa sus condiciones.

## Qué nunca sale de tu computadora

- Tu código, tus llaves y tus resultados: no se suben a nuestros servidores (no los tenemos).
- Con la app de paga, y solo si tu empresa conecta su cuenta, puede salir el resumen de la promesa 5, nunca el código.

## Limitaciones conocidas

- El historial local (`.pqc/historial/`) y los JSON de `codigo --json` NO incluyen la línea de código por defecto (promesa 19). Si pides `--incluir-fragmento`, la línea (hasta 200 caracteres) queda en el archivo y, si ahí hay un secreto, también. Mantén `.pqc/` fuera de git y revisa los JSON antes de compartirlos; usa `--salida-nube` para un resumen sin código (promesa 19: sin prueba todavía).
- No controlamos lo que haga tu IA o tu cliente MCP con lo que reciba.
- Estas promesas valen para el código de este repositorio; la prueba `test_privacidad.py` falla si un cambio las rompe.
