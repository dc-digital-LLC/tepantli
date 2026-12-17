"""Solo en la copia pública: salta, con motivo, las pruebas que leen archivos internos que no se publican."""
import pytest

INTERNO = "lee un archivo interno que no va al repositorio público (resultados del cliente de prueba, lista de pendientes, memo, caso, guion o índice de decisiones)"
SALTAR = {
    "test_aviso_reportes.py": ["test_reportes_de_clienteprueba_ya_generados"],
    "test_cbom_campos.py": ["test_clienteprueba_guardado_cumple_1_7"],
    "test_cbom_esquema.py": ["test_cbom_de_clienteprueba_valido_y_sin_codigo", "test_unir_valida_en_cada_version"],
    "test_demo.py": ["test_cbom_unido_de_la_empresa"],
    "test_eua_grande.py": ["test_clienteprueba_mismos_datos_en_json_compacto"],
    "test_excepciones_vencen.py": ["test_formato_viejo_sigue_igual"],
    "test_guia_proveedores.py": ["test_cli_y_clienteprueba"],
    "test_memo_posicionamiento.py": ["test_sin_palabras_prohibidas_ni_precios", "test_estructura_y_largo"],
    "test_mexico.py": ["test_por_confirmar_lista_las_url_pendientes"],
    "test_pagina.py": ["test_llms_incluye_nuevas_y_estudio_sin_fechas_de_normas", "test_caso_clienteprueba_borrador_limpio",
                       "test_index_enlaza_caso"],
    "test_paginas_pares.py": ["test_todas_las_paginas_tienen_par_declarado", "test_mismo_numero_de_secciones",
                              "test_par_se_enlaza_entre_si", "test_sin_paginas_huerfanas",
                              "test_readme_de_un_minuto_arriba_sin_rondas_ni_terminos_internos"],
    "test_plan_comun.py": ["test_reportes_de_clienteprueba_regenerados"],
    "test_por_confirmar.py": ["test_lista_existe_con_secciones", "test_todo_archivo_de_datos_con_marca_esta_en_la_lista"],
    "test_proveedores.py": ["test_clienteprueba_detecta_sat_y_aws", "test_cli_proveedores_clienteprueba"],
    "test_textos.py": ["test_salidas_iguales_a_la_referencia"],
    "test_verificar.py": ["test_clienteprueba_eua_guardado_coincide_con_las_reglas_instaladas",
                          "test_el_ejemplo_de_clienteprueba_sale_bien_en_verificar"],
}


def pytest_collection_modifyitems(config, items):
    for item in items:
        archivo = item.nodeid.split("::")[0].rsplit("/", 1)[-1]
        nombre = item.name.split("[")[0]
        if nombre in SALTAR.get(archivo, ()):
            item.add_marker(pytest.mark.skip(reason=INTERNO))
