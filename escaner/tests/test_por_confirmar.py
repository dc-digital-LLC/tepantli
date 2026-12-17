"""the pending-items list existe, tiene sus secciones y lista todo archivo de datos/ con 'por confirmar'."""
import re
from pathlib import Path

DATOS = Path(__file__).resolve().parents[2] / "datos"
LISTA = DATOS / "POR-CONFIRMAR.md"
SECCIONES = ("Normas de EUA", "CNSA 2.0", "Regla FAR", "Licencias", "OpenSSH", "MCP", "SAT", "Proveedores de México",
             "Competencia")
MARCAS = re.compile(r"por confirmar|to be verified|no se pudo confirmar|no confirmado|TBC", re.I)


def test_lista_existe_con_secciones():
    texto = LISTA.read_text(encoding="utf-8")
    for s in SECCIONES:
        assert re.search(rf"^## \d+\. .*{re.escape(s)}", texto, re.M), s
    assert "ALTA" in texto and "Retoma" in texto


def test_todo_archivo_de_datos_con_marca_esta_en_la_lista():
    texto = LISTA.read_text(encoding="utf-8")
    for f in DATOS.iterdir():
        if f.name == LISTA.name or f.suffix not in (".md", ".json"):
            continue
        if MARCAS.search(f.read_text(encoding="utf-8")):
            assert f"datos/{f.name}" in texto, f"{f.name} tiene un 'por confirmar' que no está en POR-CONFIRMAR.md"
