from app.pagos import crear_llave_de_la_tienda, firmar_recibo, huella_del_recibo


def test_huella_estable():
    assert huella_del_recibo("a") == huella_del_recibo("a")


def test_firma_del_recibo():
    llave = crear_llave_de_la_tienda()
    firma = firmar_recibo(llave, "recibo 1")
    llave.public_key().verify(firma, "recibo 1".encode("utf-8"))
