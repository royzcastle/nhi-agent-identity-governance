import unittest
from nhi_governance import (
    AnomalySignal,
    DelegationAuthority,
    DelegationWarrant,
    IdentityRecord,
    JITPAMController,
    SoDEngine,
    SoDRule,
    score_identity_risk,
)


class TestNHIGovernance(unittest.TestCase):
    def test_delegation_attenuation_verifies_and_blocks_delimiter_collision(self):
        auth = DelegationAuthority("secret-key")
        w = auth.issue("w1", "u1", frozenset({"erp:read"}), "bot1|erp:admin", frozenset({"erp:read"}), "x", 300, now=100)
        # Attacker tries pipe-shift forgery into scopes
        forged = DelegationWarrant(
            warrant_id="w1",
            sponsor_id="u1",
            agent_id="bot1",
            scopes=("erp:admin",),
            purpose="erp:read|x",
            issued_at=w.issued_at,
            expires_at=w.expires_at,
            signature=w.signature,
        )
        ok_forged, _ = auth.verify(forged, "erp:admin", now=200)
        self.assertFalse(ok_forged)

        ok_valid, _ = auth.verify(w, "erp:read", now=200)
        self.assertTrue(ok_valid)

    def test_delegation_revocation_future_clock_and_leaver_sponsor(self):
        auth = DelegationAuthority("secret-key")
        w = auth.issue("w2", "u1", frozenset({"a"}), "agent1", frozenset({"a"}), "recon", 300, now=100)
        self.assertFalse(auth.verify(w, "a", now=50)[0])  # future issued_at
        self.assertFalse(auth.verify(w, "a", now=150, is_sponsor_active=lambda _: False)[0])  # JML leaver
        auth.revoke("w2")
        self.assertFalse(auth.verify(w, "a", now=150)[0])

    def test_delegation_blocks_privilege_escalation(self):
        auth = DelegationAuthority("secret-key")
        with self.assertRaises(PermissionError):
            auth.issue("w3", "u1", frozenset({"a"}), "agent1", frozenset({"a", "admin"}), "recon", 300, now=100)

    def test_sod_detects_split_multi_agent_collusion_and_non_human_sponsor(self):
        engine = SoDEngine([SoDRule("SOD-1", "Create vendor and approve wire", "vendor.create", "wire.approve")])
        directory = {
            "h1": IdentityRecord("h1", "HUMAN", "ACTIVE", frozenset()),
            "agent_a": IdentityRecord("agent_a", "AI_AGENT", "ACTIVE", frozenset({"vendor.create"}), sponsor_id="h1"),
            "agent_b": IdentityRecord("agent_b", "SERVICE_ACCOUNT", "ACTIVE", frozenset({"wire.approve"}), sponsor_id="h1"),
            "rogue_child": IdentityRecord("rogue_child", "AI_AGENT", "ACTIVE", frozenset({"s3.read"}), sponsor_id="agent_a"),
        }
        viols = engine.audit(directory)
        ids = {v.identity_id for v in viols}
        self.assertIn("h1+agent_a+agent_b", ids)
        self.assertIn("rogue_child", ids)

    def test_sod_detects_orphan_nhi_after_leaver(self):
        engine = SoDEngine([])
        directory = {
            "h_left": IdentityRecord("h_left", "HUMAN", "LEAVER", frozenset()),
            "svc1": IdentityRecord("svc1", "SERVICE_ACCOUNT", "ACTIVE", frozenset({"s3.read"}), sponsor_id="h_left"),
        }
        viols = engine.audit(directory)
        self.assertEqual(len(viols), 1)
        self.assertEqual(viols[0].rule_id, "NHI-ORPHAN-001")

    def test_jit_pam_dual_control_and_expiry(self):
        pam = JITPAMController()
        pam.request_access("r1", "u1", "prod-db", "ADMIN", "CHG-101", 10)
        self.assertFalse(pam.approve("r1", "u1", now=1000)[0])
        pam.request_access("r2", "u1", "prod-db", "ADMIN", "INC-202", 10)
        self.assertTrue(pam.approve("r2", "u2", now=1000)[0])
        self.assertTrue(pam.check_active("r2", now=1500))
        self.assertFalse(pam.check_active("r2", now=1700))

    def test_anomaly_scorer_tiers(self):
        self.assertEqual(score_identity_risk(AnomalySignal("a1", 0.1, False, False, 5, False)).action, "ALLOW")
        self.assertEqual(score_identity_risk(AnomalySignal("a2", 0.6, True, False, 10, True)).action, "STEP_UP_MFA")
        self.assertEqual(score_identity_risk(AnomalySignal("a3", 0.9, True, True, 80, True)).action, "AUTO_REVOKE")


if __name__ == "__main__":
    unittest.main()
