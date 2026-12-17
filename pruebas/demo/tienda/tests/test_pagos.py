from app.pagos import huella_del_recibo


def test_huella_tiene_40_caracteres():
    assert len(huella_del_recibo("recibo 1")) == 40
