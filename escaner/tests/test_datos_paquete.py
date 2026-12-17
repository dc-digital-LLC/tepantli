"""Los datos que usa el código viajan dentro del paquete (R27.8) y se leen con importlib.resources."""
import json
from pathlib import Path
import pathlib

from tepantli import recursos
from tepantli.proveedores import base
from tepantli.reportes import cbom_unir, eua, mexico

PAQ = pathlib.Path(__file__).resolve().parents[1] / "tepantli"
RAIZ = PAQ.parents[1]


def test_datos_dentro_del_paquete_y_no_duplicados():
    for n in ("proveedores-mx.json", "normas-eua.json", "normas-mx.json"):
        assert (PAQ / "datos" / n).is_file()
        assert not (RAIZ / "datos" / n).exists(), f"{n} duplicado en datos/ de la raíz (una sola fuente de verdad)"
    assert (PAQ / "datos" / "cyclonedx" / "LICENSE").is_file()


def test_pyproject_declara_package_data():
    t = (PAQ.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert "package-data" in t and "datos/*.json" in t and "datos/cyclonedx/*.json" in t and "cyclonedx/LICENSE" in t


def test_se_leen_desde_el_paquete_sin_datos_local(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert base.cargar().proveedores
    assert json.loads(eua.buscar_normas().read_text(encoding="utf-8"))
    assert mexico.cargar()
    assert (cbom_unir.DIR_ESQUEMA / "bom-1.7.schema.json").is_file()


def test_datos_de_la_carpeta_actual_no_gana_s52_04(tmp_path, monkeypatch):
    """S52-04: un `./datos/*.json` de un repo hostil NO sustituye los datos del producto (ni por archivo ni por enlace)."""
    fuera = tmp_path / "fuera"
    fuera.mkdir()
    (fuera / "x.json").write_text('{"requisitos": []}', encoding="utf-8")
    repo = tmp_path / "repo"
    (repo / "datos").mkdir(parents=True)
    (repo / "datos" / "normas-mx.json").write_text('{"requisitos": [{"id": "hostil"}]}', encoding="utf-8")
    (repo / "datos" / "normas-eua.json").write_text('[{"id": "hostil"}]', encoding="utf-8")
    try:
        (repo / "datos" / "proveedores-mx.json").symlink_to(fuera / "x.json")
    except (OSError, NotImplementedError):
        (repo / "datos" / "proveedores-mx.json").write_text("{}", encoding="utf-8")
    monkeypatch.chdir(repo)
    for n in ("normas-mx.json", "normas-eua.json", "proveedores-mx.json"):
        r = recursos.buscar(n)
        assert r is not None and "hostil" not in r.read_text(encoding="utf-8")
        assert Path(str(r)).resolve() != (repo / "datos" / n).resolve()
    assert "hostil" not in json.dumps(mexico.cargar())
    assert base.cargar().proveedores
    # la ruta explícita (--base / --normas) sí se respeta
    assert mexico.buscar(str(repo / "datos" / "normas-mx.json")) == Path(repo / "datos" / "normas-mx.json")
