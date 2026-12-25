"""Segregation-of-Duties (SoD) and JML orphan NHI governance engine."""
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional


@dataclass(frozen=True)
class IdentityRecord:
    identity_id: str
    kind: str  # "HUMAN" | "AI_AGENT" | "SERVICE_ACCOUNT"
    status: str  # "ACTIVE" | "LEAVER" | "SUSPENDED"
    entitlements: FrozenSet[str]
    sponsor_id: Optional[str] = None


@dataclass(frozen=True)
class SoDRule:
    rule_id: str
    description: str
    entitlement_a: str
    entitlement_b: str
    severity: str = "HIGH"


@dataclass(frozen=True)
class SoDViolation:
    rule_id: str
    identity_id: str
    severity: str
    detail: str


class SoDEngine:
    def __init__(self, rules: List[SoDRule]):
        self._rules = list(rules)

    def audit(self, directory: Dict[str, IdentityRecord]) -> List[SoDViolation]:
        violations: List[SoDViolation] = []
        for ident in directory.values():
            # 1. Check Orphan NHI (AI agent / service account whose human sponsor is missing or LEAVER)
            if ident.kind in ("AI_AGENT", "SERVICE_ACCOUNT") and ident.status == "ACTIVE":
                sponsor = directory.get(ident.sponsor_id or "")
                if not sponsor or sponsor.status != "ACTIVE":
                    violations.append(
                        SoDViolation(
                            rule_id="NHI-ORPHAN-001",
                            identity_id=ident.identity_id,
                            severity="CRITICAL",
                            detail=f"Active {ident.kind} has inactive or missing sponsor '{ident.sponsor_id}'",
                        )
                    )

            if ident.status != "ACTIVE":
                continue

            # 2. Check direct SoD toxic combinations
            for rule in self._rules:
                if rule.entitlement_a in ident.entitlements and rule.entitlement_b in ident.entitlements:
                    violations.append(
                        SoDViolation(
                            rule_id=rule.rule_id,
                            identity_id=ident.identity_id,
                            severity=rule.severity,
                            detail=f"Direct toxic combination ({rule.entitlement_a} + {rule.entitlement_b}): {rule.description}",
                        )
                    )

            # 3. Check composite Human + Delegated AI Agent SoD bypass
            if ident.kind == "AI_AGENT" and ident.sponsor_id in directory:
                sponsor = directory[ident.sponsor_id]
                if sponsor.status == "ACTIVE":
                    combined = ident.entitlements | sponsor.entitlements
                    for rule in self._rules:
                        direct_sponsor = rule.entitlement_a in sponsor.entitlements and rule.entitlement_b in sponsor.entitlements
                        direct_agent = rule.entitlement_a in ident.entitlements and rule.entitlement_b in ident.entitlements
                        if (
                            rule.entitlement_a in combined
                            and rule.entitlement_b in combined
                            and not direct_sponsor
                            and not direct_agent
                        ):
                            violations.append(
                                SoDViolation(
                                    rule_id=rule.rule_id,
                                    identity_id=f"{sponsor.identity_id}+{ident.identity_id}",
                                    severity="CRITICAL",
                                    detail=f"Composite Human+Agent SoD conflict ({rule.entitlement_a} + {rule.entitlement_b})",
                                )
                            )
        return violations
