# 5-minute demo script: a software contractor selling to a US agency

Invented example: "Federal Tickets API", a small company with a Go API (ECDSA), Java signing (RSA), Terraform
(API Gateway and NLB) and sshd. It is not a real company. Everything runs on your computer, offline, with no
accounts. Nothing here talks about cost, and nothing promises compliance. *(Notas en español en cursiva.)*

## Before you start (off camera, 30 seconds)

```bash
bash pruebas/demo-eua/correr-demo.sh /tmp/pqc-demo-eua
```
Open `/tmp/pqc-demo-eua/eua/report.html` and `/tmp/pqc-demo-eua/app/index.html` in two tabs.
*(Un comando arma todo. Las llaves y el certificado de PRUEBA se generan al correr; no están en el repo.)*

## 0:00 – 0:40 | The problem in one breath

**Say:** "Today's public-key cryptography (RSA and elliptic curves) falls to a large quantum computer, and traffic recorded today can be opened later. NIST has already published the replacements: ML-KEM for key exchange (FIPS 203) and ML-DSA for signatures (FIPS 204). The hard part is finding where you still use the old ones."
**Show:** the project folder (`contratista/`: Go, Java, Terraform, sshd, a test certificate).
*(Gancho: "guardar hoy, descifrar después".)*

## 0:40 – 1:40 | First scan: read-only

**Show:** `/tmp/pqc-demo-eua/scan.txt`.
**Say:** "One command, file and line. ECDSA P-256 and SHA-1 in Go, RSA-2048 in Java, an RSA certificate, a TLS 1.0 policy on the API Gateway, an NLB policy without ML-KEM, SSH without a post-quantum exchange, and a private key left in the tests. Light: **red, 13 reds and 4 yellows**. The scan changes nothing and your code never leaves your computer."
*(Solo mira; nada sale de la computadora.)*

## 1:40 – 3:10 | The US report (`eua/report.html`)

**Show, in this order:** executive summary, inventory, risk matrix, roadmap, then the "Requirements" table.
**Say, about each reference — and be explicit about what is confirmed and what is not:**
- **NIST IR 8547 (final, October 2026):** RSA, ECDSA, EdDSA, DH and ECDH are "deprecated after 2030" and "disallowed after 2035". The document gives the years, not an exact day. *(Confirmado: leído en el PDF.)*
- **Executive Order 14412 (signed 2026-06-22):** for federal high-value and high-impact systems, post-quantum key establishment by 2030-12-31 and post-quantum signatures by 2031-12-31. It speaks to agencies; contractors are reached through a rule from the FAR Council.
- **The FAR rule: TO BE CONFIRMED.** The order asks the FAR Council for a proposed rule within 180 days (about 2026-12-19), requiring "covered contractors" to follow NIST FIPS, including post-quantum ones, by 2030-12-31. As of our last check it was **not found published**, and the order does **not** define "covered contractor". So we do not tell this company what it must do; we show the plan and mark the row "to be verified". *(Por confirmar: no decir que "debe" nada hasta que salga la regla.)*
- **Also "to be verified" in the report:** NSM-10 formal status, the NSA CNSA 2.0 FAQ v2.2 and its December advisory (the PDFs did not open), and CISA's product-category list.
**Say:** "This report is a planning aid. It is not a certification and not a statement that anyone complies."

## 3:10 – 4:10 | The change plan and the app

**Show:** `/tmp/pqc-demo-eua/change-plan.md` (or `app/change-plan.html`), then `app/index.html`.
**Say:** "Step by step: the order, the command to see each diff, what to test before and after, how to undo, who owns it, and which stage it falls in. The plan applies nothing; a person reviews and runs each step, and reloads the service themselves." Mention that SSH needs OpenSSH 9.9 or newer and that you must not close your current SSH session until you have tested a new one.
**Show:** `app/owner-summary.html` (plain language for the owner), `app/roadmap.csv` and `roadmap.ics` (to a calendar), `app/decisions.html`.
*(El dueño ve semáforo y tres problemas; el equipo técnico ve el plan paso a paso.)*

## 4:10 – 4:40 | One inventory file for the whole company (merged CBOM)

**Show:** `/tmp/pqc-demo-eua/cbom-unido.cdx.json` (CycloneDX 1.7, validated against the official schema; made with `pqc-scan cbom --unir`).
**Say:** "The code scan and the US report each produce a cryptographic bill of materials. One command merges them into a single machine-readable inventory for the company, which is what agencies and tools exchange. It is built locally and contains no source code."
*(Un solo CBOM de la empresa: código + reporte EUA.)*

## 4:40 – 5:00 | Close

**Say:** "Open scanner, free first scan, an inventory and a plan the owner can read. What we still need to settle: when the FAR rule appears, we update the contractor section; until then it stays 'to be verified'."
*(Cierre honesto: lo pendiente queda marcado, sin promesas.)*

## If something goes wrong
- `python3 -c "import cryptography"` fails: `pip install cryptography` (the only dependency).
- To start over, delete the output folder and run the script again.
- The counts (13 red / 4 yellow) can change if rules are added; `test_demo_eua.py` watches them.
