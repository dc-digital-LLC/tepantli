from app.pagos import huella_del_recibo


def test_huella_estable():
    assert huella_del_recibo("a") == huella_del_recibo("a")
