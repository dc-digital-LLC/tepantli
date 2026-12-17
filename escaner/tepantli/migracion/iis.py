"""`pqc-scan arreglar iis`: SOLO guía de texto para IIS / Windows (no hay archivo que editar ni que aplicar)."""
from __future__ import annotations

GUIA = [
    "IIS usa Schannel, el componente de Windows: sus protocolos TLS se configuran en el registro de Windows, no en un archivo de IIS.",
    "1. Respalda: `reg export \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\" schannel-respaldo.reg` y haz un punto de restauración.",
    "2. Protocolos viejos: bajo `HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server` (y `TLS 1.1`) crea `Enabled=0` y `DisabledByDefault=1` (DWORD); deja habilitados TLS 1.2 y 1.3 si tu Windows Server los trae. Requiere reiniciar.",
    "3. Haz el cambio en un servidor de pruebas primero: apagar TLS 1.0/1.1 deja fuera a clientes viejos (Windows antiguos, .NET viejo, impresoras, integraciones).",
    "4. Intercambio postcuántico en Schannel (fuente: documentación de Microsoft, project docs R19.38): Windows 11 24H2/25H2 y Windows Server 2025, con las actualizaciones de 2026, traen los grupos híbridos con ML-KEM (`X25519_MLKEM768` y otros), solo para TLS 1.3 y APAGADOS por defecto; la build exacta está POR CONFIRMAR. Se activan con la política de grupo \"ECC Curve Order\" o, en PowerShell elevado, `Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` (`-Position 0` lo pone primero; la política de grupo manda sobre el cmdlet; el orden toma efecto al reiniciar). `Disable-TlsEccCurve` y `Enable-TlsCipherSuite` son del mismo módulo TLS: sus nombres exactos están por confirmar. En un Windows más viejo, pon el grupo híbrido en el proxy inverso con OpenSSL 3.5+ (nginx, HAProxy, un balanceador).",
    "5. Comprueba desde otra máquina: `pqc-scan red SERVIDOR:443` (protocolos aceptados y grupo negociado).",
    "6. Cómo deshacer: importa el respaldo (`reg import schannel-respaldo.reg`) y reinicia.",
    "pqc-scan no toca el registro de Windows ni IIS: esto es solo una guía.",
]


GUIA_EN = [
    "IIS uses Schannel, the Windows component: its TLS protocols are configured in the Windows registry, not in an IIS file.",
    "1. Back up: `reg export \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\" schannel-respaldo.reg` and make a restore point.",
    "2. Old protocols: under `HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server` (and `TLS 1.1`) create `Enabled=0` and `DisabledByDefault=1` (DWORD); leave TLS 1.2 and 1.3 enabled if your Windows Server has them. It requires a restart.",
    "3. Make the change on a test server first: turning off TLS 1.0/1.1 locks out old clients (old Windows, old .NET, printers, integrations).",
    "4. Post-quantum exchange (X25519MLKEM768) in Schannel: from which Windows Server version and how it is turned on is TO BE CONFIRMED (it has no source in project docs). In the meantime, if IIS is behind a reverse proxy with OpenSSL 3.5+ (nginx, HAProxy, a load balancer), set the hybrid group there.",
    "5. Check from another machine: `pqc-scan red SERVER:443` (accepted protocols and negotiated group).",
    "6. How to undo: import the backup (`reg import schannel-respaldo.reg`) and restart.",
    "pqc-scan does not touch the Windows registry or IIS: this is only a guide.",
]


def _main(args) -> int:
    en = getattr(args, "_idioma", "es") == "en"
    print("Guide for IIS / Windows (text only; nothing is run or changed):" if en
          else "Guía para IIS / Windows (solo texto; no se ejecuta ni se cambia nada):")
    for g in (GUIA_EN if en else GUIA):
        print(f"  {g}")
    return 0


def registrar(asub) -> None:
    p = asub.add_parser("iis", help="Guía (solo texto) para IIS/Windows: protocolos TLS y postcuántico",
                        description="Solo imprime una guía; no hay archivo que editar y no cambia nada.")
    p.set_defaults(ejecutar=_main)
