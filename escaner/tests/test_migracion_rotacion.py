"""R19.4: pasos guiados de rotación en `arreglar plan` (KMS, PKI, almacenes, certificados): orden, nada automático, ES/EN."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.migracion import plan, rotacion

REGLAS = {"PQC-KMS-001": "kms-aws", "PQC-KMS-010": "kms-gcp", "PQC-KMS-020": "kms-azure", "PQC-PKI-001": "pki-vault",
          "PQC-PKI-010": "pki-certmanager", "PQC-PKI-030": "pki-step", "PQC-ALM-KEY-001": "almacen-llave",
          "PQC-ALM-VENC-001": "almacen-venc", "PQC-ALM-JKS-001": "almacen", "PQC-CERT-RSA-001": "certificado"}


def _res():
    hs = [{"regla": r, "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA", "archivo": f"f{i}.txt", "linea": 1}
          for i, r in enumerate(REGLAS)]
    hs.append({"regla": "PQC-KMS-003", "nivel": "verde", "categoria": "codigo", "algoritmo": "ML-DSA", "archivo": "bien.tf", "linea": 1})
    return {"herramienta": "pqc-scan", "objetivo": "/no-existe", "hallazgos": hs}


@pytest.mark.parametrize("regla,fam", REGLAS.items())
def test_familias_y_cuatro_pasos_en_orden(regla, fam):
    assert rotacion.familia_de(regla) == fam
    for idioma in ("es", "en"):
        g = rotacion.guia(fam, idioma)
        assert [x["n"] for x in g] == [1, 2, 3, 4]
        assert [x["titulo"] for x in g] == list(rotacion.PASOS[idioma])
        assert all(len(x["texto"]) > 40 for x in g)


def test_verdes_y_reglas_ajenas_no_tienen_rotacion():
    assert rotacion.familia_de("PQC-KMS-003") is None and rotacion.familia_de("PQC-PKI-003") is None
    assert rotacion.familia_de("PQC-ALM-INFO-001") is None and rotacion.familia_de("PQC-TLS-001") is None


def test_plan_tiene_un_paso_por_archivo_con_rol_y_etapa_y_nada_automatico():
    d = plan.construir(_res(), "es", "2026-12-13")
    pasos = d["pasos"]
    assert len(pasos) == len(REGLAS) and all(p["fase"] == 6 for p in pasos)
    for p in pasos:
        assert p["aplicar"] is None and p["rol"] in ("infra", "eng") and p["etapa"] in ("S0", "S2")
        assert [r["n"] for r in p["rotacion"]] == [1, 2, 3, 4] and p["meta"]
        assert "nunca" in " ".join(p["avisos"]) or "no crea" in " ".join(p["avisos"])
    md = plan.a_markdown(d)
    assert "--aplicar" not in md and md.count("Rotación guiada (nunca automática)") == len(REGLAS)


def test_ejemplos_solo_donde_hay_fuente():
    con = {fam for fam in rotacion._GUIAS if rotacion.guia(fam, "es")[0]["ejemplo"]}
    assert con == {"kms-aws", "kms-gcp", "kms-azure", "pki-vault", "pki-certmanager"}
    assert "ML_DSA_65" in " ".join(rotacion.guia("kms-aws", "es")[0]["ejemplo"])
    assert "ml-dsa" in " ".join(rotacion.guia("pki-vault", "es")[0]["ejemplo"])
    assert "MLDSA" in " ".join(rotacion.guia("pki-certmanager", "es")[0]["ejemplo"])
    assert all("por confirmar" in x["texto"] or "bridge" in x["texto"] or "puente" in x["texto"] for x in rotacion.guia("kms-azure", "es")[:1])


def test_azure_no_afirma_ml_dsa():
    t = " ".join(x["texto"] for x in rotacion.guia("kms-azure", "es"))
    assert "NO tiene ML-DSA" in t and "3072" in t


def test_es_y_en_y_orden_de_fases():
    es = plan.texto(_res(), "es", "2026-12-13")
    en = plan.texto(_res(), "en", "2026-12-13")
    assert "Rotación guiada" in es and "Guided rotation" in en and "Create the new key or CA" in en
    assert es.index("Crear la llave o CA nueva") < es.index("Convivir") < es.index("Cambiar el uso") < es.index("Retirar la vieja")
    assert en.index("Create the new key") < en.index("Coexist") < en.index("Switch usage") < en.index("Retire the old")
    assert "Fase 6" in es and "Phase 6" in en


def test_comando_plan_no_escribe_nada_salvo_el_plan(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "res.json").write_text(json.dumps(_res()))
    assert main(["arreglar", "plan", "--resultados", "res.json", "--salida", "PLAN.md"]) == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == ["PLAN.md", "res.json"]
    assert "Rotación guiada" in (tmp_path / "PLAN.md").read_text(encoding="utf-8")


def test_guia_dice_alfa_de_cert_manager_y_versiones_de_vault():
    # R19.14 (REVISOR): cert-manager MLDSA es preliminar; Vault ml-dsa pide Vault >= 2.2.0 y provider >= 5.13.0
    from tepantli.migracion import rotacion
    import json
    for i in range(2):
        t = json.dumps([rotacion._pki_cm(i), rotacion._pki_vault(i)], ensure_ascii=False)
        assert "MLDSAPrivateKeys" in t and "v1.21.3" in t and "2.2.0" in t and "5.13.0" in t
        assert "PRELIMINAR" in t and "PRELIMINARY" in t
