# Formato de la base de proveedores (hueco 2)

Archivo: `datos/proveedores-mx.json` (lo llena el agente 8; lo leen los agentes 4 y 7).

```json
{
  "version": 1,
  "actualizado": "AAAA-MM-DD",
  "proveedores": [
    {
      "id": "sat",                      // único, minúsculas
      "nombre": "SAT",
      "tipo": "gobierno",               // pac | banco | erp | hosting | correo | nube | gobierno | pagos | otro
      "dominios": ["sat.gob.mx"],       // para detectarlo en código/config/certificados
      "paquetes": [],                   // npm/pypi/maven/go que lo delatan, ej. "facturama"
      "palabras": ["CFDI", "CSD", "e.firma"],  // pistas en el código (mayúsculas/minúsculas no importan)
      "estado_pq": "desconocido",       // listo | en_camino | sin_plan | desconocido
      "resumen_pq": "Texto corto y verificable de lo que han dicho públicamente.",
      "fuentes": [{"url": "https://...", "titulo": "...", "fecha": "AAAA-MM-DD", "cita": "cita corta textual (opcional)"}],
      "contacto_publico": "url de soporte o contacto, si es pública",
      "revisado": "AAAA-MM-DD",         // última revisión de fuentes públicas (R19.37)
      "pregunta_sugerida": "Hola... Muchas gracias.",     // amable y concreta, ES; la guía la imprime
      "pregunta_sugerida_en": "Hello... Thank you."        // lo mismo en inglés
    }
  ]
}
```

Reglas:
- `estado_pq` solo puede ser `listo` o `en_camino` si hay una **fuente pública** que lo diga. Sin fuente: `desconocido`. Nunca inventar.
- No se guardan datos personales ni contactos privados.

## Salida de la detección (agente 4)

`pqc-scan proveedores RUTA_O_RESULTADOS --base datos/proveedores-mx.json --json salida.json` produce un resultado de pqc-scan (`tipo: "proveedores"`) con un hallazgo por proveedor detectado: `categoria: "proveedor"`, `algoritmo`: nombre del proveedor, `evidencia`: {`proveedor_id`, `tipo`, `estado_pq`, `pistas`: [{archivo, linea, por}]}. El nivel sale de `estado_pq`: listo=verde, en_camino=amarillo, sin_plan/desconocido=rojo… pero si no hay criptografía vieja ligada a él, amarillo.

## Semáforo y correos (agente 7)

Lee esa salida y genera la tabla por proveedor y un borrador de correo ES/EN por proveedor. **Ningún correo se envía.**
