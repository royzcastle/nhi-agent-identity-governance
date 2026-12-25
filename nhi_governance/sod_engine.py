"""Fleet-wide Segregation-of-Duties (SoD) and JML orphan NHI governance engine."""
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
        nhis_by_sponsor: Dict[str, List[IdentityRecord]] = {}

        for ident in directory.values():
            # 1. Orphan or non-human-sponsored NHI check
            if ident.kind in ("AI_AGENT", "SERVICE_ACCOUNT") and ident.status == "ACTIVE":
                sponsor = directory.get(ident.sponsor_id or "")
                if not sponsor or sponsor.status != "ACTIVE" or sponsor.kind != "HUMAN":
                    violations.append(
                        SoDViolation(
                            rule_id="NHI-ORPHAN-001",
                            identity_id=ident.identity_id,
                            severity="CRITICAL",
                            detail=f"Active {ident.kind} lacks an ACTIVE HUMAN sponsor (sponsor='{ident.sponsor_id}')",
                        )
                    )
                else:
                    nhis_by_sponsor.setdefault(sponsor.identity_id, []).append(ident)

            if ident.status != "ACTIVE":
                continue

            # 2. Direct single-identity SoD toxic combinations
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

        # 3. Fleet-wide Human + Multi-NHI (AI_AGENT + SERVICE_ACCOUNT) blast-radius SoD check
        for sponsor_id, sponsored_nhis in nhis_by_sponsor.items():
            sponsor = directory[sponsor_id]
            fleet_union = set(sponsor.entitlements)
            for nhi in sponsored_nhis:
                fleet_union.update(nhi.entitlements)
            nhi_ids = sorted(n.identity_id for n in sponsored_nhis)

            for rule in self._rules:
                if rule.entitlement_a not in fleet_union or rule.entitlement_b not in fleet_union:
                    continue
                # Skip if already reported as direct single-entity conflict on sponsor alone with no NHI contribution
                sponsor_direct = rule.entitlement_a in sponsor.entitlements and rule.entitlement_b in sponsor.entitlements
                nhi_direct = any(
                    rule.entitlement_a in n.entitlements and rule.entitlement_b in n.entitlements
                    for n in sponsored_nhis
                )
                if not sponsor_direct and not nhi_direct:
                    violations.append(
                        SoDViolation(
                            rule_id=rule.rule_id,
                            identity_id=f"{sponsor_id}+{'+'.join(nhi_ids)}",
                            severity="CRITICAL",
                            detail=f"Fleet-wide Human+NHI blast-radius SoD conflict ({rule.entitlement_a} + {rule.entitlement_b})",
                        )
                    )
        return violations
