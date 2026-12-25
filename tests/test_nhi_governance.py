import unittest
from nhi_governance import (
    AnomalySignal,
    DelegationAuthority,
    IdentityRecord,
    JITPAMController,
    SoDEngine,
    SoDRule,
    score_identity_risk,
)


class TestNHIGovernance(unittest.TestCase):
    def test_delegation_attenuation_succeeds_and_verifies(self):
        auth = DelegationAuthority("secret-key")
        w = auth.issue("w1", "u1", frozenset({"a", "b"}), "agent1", frozenset({"a"}), "recon", 300, now=100)
        ok, _ = auth.verify(w, "a", now=200)
        self.assertTrue(ok)
        ok_missing, _ = auth.verify(w, "b", now=200)
        self.assertFalse(ok_missing)

    def test_delegation_blocks_privilege_escalation(self):
        auth = DelegationAuthority("secret-key")
        with self.assertRaises(PermissionError):
            auth.issue("w2", "u1", frozenset({"a"}), "agent1", frozenset({"a", "admin"}), "recon", 300, now=100)

    def test_delegation_rejects_expired_warrant(self):
        auth = DelegationAuthority("secret-key")
        w = auth.issue("w3", "u1", frozenset({"a"}), "agent1", frozenset({"a"}), "recon", 60, now=100)
        ok, msg = auth.verify(w, "a", now=200)
        self.assertFalse(ok)
        self.assertIn("expired", msg.lower())

    def test_delegation_rejects_excessive_ttl(self):
        auth = DelegationAuthority("secret-key")
        with self.assertRaises(ValueError):
            auth.issue("w4", "u1", frozenset({"a"}), "agent1", frozenset({"a"}), "recon", 99999, now=100)

    def test_sod_detects_direct_and_composite_human_agent_conflict(self):
        engine = SoDEngine([SoDRule("SOD-1", "Create vendor and approve wire", "vendor.create", "wire.approve")])
        directory = {
            "h1": IdentityRecord("h1", "HUMAN", "ACTIVE", frozenset({"vendor.create"})),
            "a1": IdentityRecord("a1", "AI_AGENT", "ACTIVE", frozenset({"wire.approve"}), sponsor_id="h1"),
            "h2": IdentityRecord("h2", "HUMAN", "ACTIVE", frozenset({"vendor.create", "wire.approve"})),
        }
        viols = engine.audit(directory)
        ids = {v.identity_id for v in viols}
        self.assertIn("h1+a1", ids)
        self.assertIn("h2", ids)

    def test_sod_detects_orphan_nhi_after_leaver(self):
        engine = SoDEngine([])
        directory = {
            "h_left": IdentityRecord("h_left", "HUMAN", "LEAVER", frozenset()),
            "svc1": IdentityRecord("svc1", "SERVICE_ACCOUNT", "ACTIVE", frozenset({"s3.read"}), sponsor_id="h_left"),
        }
        viols = engine.audit(directory)
        self.assertEqual(len(viols), 1)
        self.assertEqual(viols[0].rule_id, "NHI-ORPHAN-001")

    def test_jit_pam_blocks_self_approval(self):
        pam = JITPAMController()
        pam.request_access("r1", "u1", "prod-db", "ADMIN", "CHG-101", 30)
        ok, _ = pam.approve("r1", "u1", now=1000)
        self.assertFalse(ok)

    def test_jit_pam_dual_control_and_auto_expiry(self):
        pam = JITPAMController()
        pam.request_access("r2", "u1", "prod-db", "ADMIN", "INC-202", 10)
        ok, _ = pam.approve("r2", "u2", now=1000)
        self.assertTrue(ok)
        self.assertTrue(pam.check_active("r2", now=1500))
        self.assertFalse(pam.check_active("r2", now=1700))

    def test_jit_pam_requires_ticket_prefix(self):
        pam = JITPAMController()
        with self.assertRaises(ValueError):
            pam.request_access("r3", "u1", "prod-db", "ADMIN", "NO-TICKET", 10)

    def test_anomaly_scorer_low_medium_high(self):
        low = score_identity_risk(AnomalySignal("a1", 0.1, False, False, 5, False))
        self.assertEqual(low.action, "ALLOW")
        med = score_identity_risk(AnomalySignal("a2", 0.6, True, False, 10, True))
        self.assertEqual(med.action, "STEP_UP_MFA")
        high = score_identity_risk(AnomalySignal("a3", 0.9, True, True, 80, True))
        self.assertEqual(high.action, "AUTO_REVOKE")
        self.assertGreaterEqual(high.score, 75)


if __name__ == "__main__":
    unittest.main()
