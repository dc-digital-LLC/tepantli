# Evidence for your auditor

> This is evidence, not a certificate; confirm it with your auditor. It does not state that your company meets any standard: it shows what the scanner found in what was scanned.

Package date: 2026-12-15T13:00:00+00:00

## Scans included

- tienda (demo) (codigo, 2026-12-15T12:00:00+00:00): 14 findings

Findings: 11 red, 3 yellow, 0 green (14).

## By risk type

- Quantum-vulnerable: 7
- Weak today (no quantum needed): 2
- Other notice or review: 5

## Standards and what this package provides

| Standard | What it asks | What this package provides | What is missing (the company provides it) | Source |
|---|---|---|---|---|
| PCI DSS v4.0 / v4.0.1 — req. 12.3.3 | Document and review, at least every 12 months, the cryptographic cipher suites and protocols in use: an up-to-date inventory (with purpose and where used), monitoring of their continued viability, and a documented strategy to respond to changes. Best practice until March 31, 2025; a requirement after. | The inventory: which algorithm and where (file and line, or server). | The purpose of each use, the 12-month review, the monitoring and the written strategy: the company provides them. | to be confirmed |
| ISO/IEC 27001:2022 — Anexo A 8.24 «Uso de criptografía» / Annex A 8.24 «Use of cryptography» | Define and implement rules for the effective use of cryptography, including cryptographic key management. | Where cryptography is used and which is legacy: input to review the internal rules. | The company's cryptography policy and key management (custody, rotation, access). | to be confirmed |
| NIST IR 8547 — Transition to Post-Quantum Cryptography Standards | Timeline to move off quantum-vulnerable algorithms. Final version of Oct 27, 2026: RSA, ECDSA, EdDSA, DH and ECDH of any approved size become «deprecated» after 2030 and «disallowed» after 2035; it gives no exact day. | Which findings use quantum-vulnerable algorithms and which no longer appear after the fix. | The company's internal dates and whatever was not scanned. | to be confirmed |
| NSA CNSA 2.0 (Commercial National Security Algorithm Suite 2.0) | Only for US national security systems and their vendors: ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512. Published dates: software signing exclusively with CNSA 2.0 by 2030; browsers, servers and cloud by 2033; all such systems quantum-resistant by 2035 (to be confirmed in the NSA sheet). | Which CNSA 2.0 algorithm would be the reference replacement for each finding. | Whether your company sells to US national security systems (if not, it is only a reference). | to be confirmed |

## Before and after the fix

7 of 14 findings no longer appear in the later scan; 7 are still there.

## What this package does NOT cover

- Processes, policies and people: we only see the files and servers that were scanned.
- Whatever was not scanned (other repositories, servers, devices or vendors) has no evidence here.
- The purpose of each cryptography use, the 12-month review and the written strategy that PCI DSS 12.3.3 asks for.
- Key management: custody, rotation, who has access, backups.
- Hardware modules (HSM), payment terminals and cards.
- FIPS 140-3 validation of cryptographic modules.
- Legal or contractual requirements for your company in Mexico, the US or elsewhere.
- Your auditor's opinion (QSA for PCI, ISO 27001 auditor): this package does not replace it.

## Manifest signature

Signed with Ed25519 (from the cryptography library). Ed25519 is NOT post-quantum: liboqs was not installed on this computer.

- Algorithm: Ed25519
- Library: cryptography
- Public key fingerprint: `sha256:78ffec4e6af9ec4c89ac4c630095ba8f4dbe8c030daf91e5fba7848f3e9703a1`
- One-time key (not saved): compare the fingerprint through another channel with whoever gave you the package.
- To check fingerprints and signature, offline: `pqc-scan verificar CARPETA`.

## Package files

- `evidencia.json`
- `evidencia.csv`
- `evidence.csv`
- `RESUMEN.es.md`
- `SUMMARY.en.md`
- `MANIFIESTO.sha256`
- `MANIFIESTO.firma.json`

Privacy: Generated on your computer. It includes no code or keys: only rule, algorithm and location.

> This is evidence, not a certificate; confirm it with your auditor. It does not state that your company meets any standard: it shows what the scanner found in what was scanned.
