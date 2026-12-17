"""Equivalencias de políticas TLS de AWS Elastic Load Balancing hacia sus versiones -PQ-.

Fuente: AWS, "Security policies for your Application Load Balancer"
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
(consultada 2026-12-11). Cada política `-PQ-2025-09` tiene la misma lista de
cifrados y versiones de TLS que su política base, y además ofrece intercambio de
llaves híbrido con ML-KEM (p. ej. X25519MLKEM768). Por eso el cambio no deja
fuera a clientes que hoy sí se conectan.

Solo se cambian automáticamente las que tienen equivalente exacto. Las políticas
viejas (sin TLS 1.3, o que aceptan TLS 1.1) NO tienen equivalente exacto: se avisa
y se deja la decisión a la persona.
"""
from __future__ import annotations

FUENTE = ("AWS, \"Security policies for your Application Load Balancer\": "
          "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html")

EQUIVALENCIAS: dict[str, str] = {
    "ELBSecurityPolicy-TLS13-1-3-2021-06": "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-2021-06": "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-2021-06": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06": "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06": "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-0-2021-06": "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04": "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09",
}

# Recomendación cuando no hay equivalente exacto, con fuente en project docs:
# ALB (listener HTTPS): ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 (doc de AWS para ALB);
# NLB (listener TLS): ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (R7.6, describe-ssl-policies de NLB).
RECOMENDADA_ALB = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
RECOMENDADA_NLB = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
RECOMENDADA = RECOMENDADA_NLB  # compatibilidad


def recomendada(protocolo: str | None) -> str | None:
    """HTTPS -> ALB, TLS -> NLB; cualquier otra cosa (o variable): None (hay que elegir a mano)."""
    return {"HTTPS": RECOMENDADA_ALB, "TLS": RECOMENDADA_NLB}.get((protocolo or "").upper())


def es_pq(politica: str) -> bool:
    return "-PQ-" in politica


def equivalente(politica: str) -> str | None:
    return EQUIVALENCIAS.get(politica)
