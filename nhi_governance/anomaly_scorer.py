"""Explainable identity & AI agent behavioral risk scorer aligned with financial access controls."""
from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class AnomalySignal:
    identity_id: str
    peer_entitlement_drift: float  # 0.0 - 1.0
    off_hours_access: bool
    impossible_geo_velocity: bool
    agent_tool_calls_per_min: int
    sensitive_resource_touch: bool


@dataclass(frozen=True)
class RiskAssessment:
    identity_id: str
    score: int
    action: str  # ALLOW | STEP_UP_MFA | AUTO_REVOKE
    factors: Tuple[str, ...]


def score_identity_risk(sig: AnomalySignal) -> RiskAssessment:
    score = 0
    factors = []

    drift_pts = int(round(max(0.0, min(1.0, sig.peer_entitlement_drift)) * 30))
    if drift_pts >= 12:
        score += drift_pts
        factors.append(f"Peer-group entitlement drift (+{drift_pts})")

    if sig.off_hours_access:
        score += 15
        factors.append("Off-hours privileged activity (+15)")

    if sig.impossible_geo_velocity:
        score += 35
        factors.append("Impossible travel / geo-velocity anomaly (+35)")

    if sig.agent_tool_calls_per_min > 30:
        burst = min(35, 15 + (sig.agent_tool_calls_per_min - 30) // 2)
        score += burst
        factors.append(f"AI agent tool-fanout burst {sig.agent_tool_calls_per_min}/min (+{burst})")

    if sig.sensitive_resource_touch:
        score += 15
        factors.append("Tier-0 sensitive vault/ERP target touched (+15)")

    score = min(100, score)
    if score >= 75:
        action = "AUTO_REVOKE"
    elif score >= 45:
        action = "STEP_UP_MFA"
    else:
        action = "ALLOW"

    return RiskAssessment(sig.identity_id, score, action, tuple(factors))
