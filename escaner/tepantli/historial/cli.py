"""Subcomandos `historial` y `panel`."""
from __future__ import annotations

from . import cargar, guardar
import json
import pathlib
from .panel import escribir


def _historial(args) -> int:
    destino = guardar(args.resultado, args.carpeta, incluir_fragmento=getattr(args, "incluir_fragmento", False))
    print(f"Guardado en {destino}")
    return 0


def _panel(args) -> int:
    from ..excepciones import preparar
    avisos_h: dict = {}
    exc, escaneos = preparar(args.excepciones, cargar(args.carpeta, avisos=avisos_h))
    seg = None
    if pathlib.Path(args.seguimiento).exists():
        from ..seguimiento import cargar as cargar_seg
        seg = cargar_seg(args.seguimiento)
    from . import etapas
    plan = etapas.cargar_plan(args.plan)
    arreglos = etapas._carga_lista(args.arreglos)
    salida = escribir(escaneos, args.salida, exc, seg, plan=plan, arreglos=arreglos, idioma=args.idioma,
                     avisos_historial=avisos_h)
    print(f"Panel listo: {salida} (ábrelo en tu navegador)")
    return 0


def registrar(sub) -> None:
    h = sub.add_parser("historial", help="Guarda un resultado en el historial local")
    hs = h.add_subparsers(dest="accion", required=True)
    g = hs.add_parser("guardar", help="Guarda un resultado JSON de pqc-scan")
    g.add_argument("resultado")
    g.add_argument("--carpeta", default=".pqc/historial")
    g.add_argument("--incluir-fragmento", action="store_true",
                   help="guarda también el texto de la línea de código (por defecto NO se guarda: puede haber secretos)")
    g.set_defaults(ejecutar=_historial)

    p = sub.add_parser("panel", help="Genera el panel HTML con semáforo e historial")
    p.add_argument("--carpeta", default=".pqc/historial")
    p.add_argument("--salida", default="panel-tepantli.html")
    p.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor")
    p.add_argument("--seguimiento", default=".pqc/seguimiento.json",
                   help="seguimiento de proveedores que anotó el dueño (si existe)")
    p.add_argument("--plan", default=".pqc/plan.json",
                   help="plan editable: fechas de las etapas y valores de la calculadora (si existe)")
    p.add_argument("--arreglos", default=".pqc/arreglos.json", help="registro de arreglos aplicados (si existe)")
    p.add_argument("--idioma", choices=("es", "en"), default="es", help="idioma del panel")
    p.set_defaults(ejecutar=_panel)
