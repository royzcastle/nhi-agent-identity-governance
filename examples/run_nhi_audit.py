import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nhi_governance import (
    AnomalySignal,
    DelegationAuthority,
    IdentityRecord,
    JITPAMController,
    SoDEngine,
    SoDRule,
    score_identity_risk,
)


def main():
    auth = DelegationAuthority("demo-signing-secret")
    warrant = auth.issue(
        "w-01",
        "u-fin-01",
        frozenset({"erp.read", "erp.reconcile", "payment.approve"}),
        "agent-recon-01",
        frozenset({"erp.read", "erp.reconcile"}),
        purpose="daily-treasury-reconciliation",
        ttl_seconds=600,
        now=1000,
    )
    ok, msg = auth.verify(warrant, "erp.read", now=1200)
    print(f"[Delegation] Valid={ok} ({msg})")

    engine = SoDEngine([SoDRule("SOD-FIN-01", "Vendor creation vs payment release", "vendor.create", "payment.release")])
    violations = engine.audit({
        "u-ops-1": IdentityRecord("u-ops-1", "HUMAN", "ACTIVE", frozenset({"vendor.create"})),
        "agent-pay-1": IdentityRecord("agent-pay-1", "AI_AGENT", "ACTIVE", frozenset({"payment.release"}), sponsor_id="u-ops-1"),
        "u-former": IdentityRecord("u-former", "HUMAN", "LEAVER", frozenset()),
        "agent-orphan": IdentityRecord("agent-orphan", "AI_AGENT", "ACTIVE", frozenset({"crm.export"}), sponsor_id="u-former"),
    })
    print(f"[SoD & Orphan NHI] Violations detected={len(violations)}")
    for v in violations:
        print("  -", v.rule_id, v.identity_id, v.detail)

    pam = JITPAMController()
    pam.request_access("jit-1", "u-dba-1", "sap-prod-db", "DB_ADMIN", "CHG-2026-441", 30)
    approved, pmsg = pam.approve("jit-1", "u-sec-lead", now=5000)
    print(f"[JIT PAM] Approved={approved}: {pmsg}")

    risk = score_identity_risk(AnomalySignal("agent-recon-01", 0.85, True, False, 65, True))
    print(f"[Risk Scorer] Score={risk.score}, Action={risk.action}, Factors={risk.factors}")


if __name__ == "__main__":
    main()
