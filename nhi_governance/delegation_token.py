"""Scoped HMAC-SHA256 human-to-AI-agent delegation warrant using canonical JSON framing."""
from dataclasses import dataclass
import hashlib
import hmac
import json
import time
from typing import Callable, FrozenSet, Optional, Set, Tuple


@dataclass(frozen=True)
class DelegationWarrant:
    warrant_id: str
    sponsor_id: str
    agent_id: str
    scopes: Tuple[str, ...]
    purpose: str
    issued_at: int
    expires_at: int
    signature: str


class DelegationAuthority:
    MAX_TTL_SECONDS = 3600

    def __init__(self, signing_key: str):
        if not signing_key or not signing_key.strip():
            raise ValueError("signing_key must be non-empty")
        self._key = signing_key.encode("utf-8")
        self._revoked: Set[str] = set()

    def revoke(self, warrant_id: str) -> None:
        self._revoked.add(warrant_id)

    @staticmethod
    def _canonical_body(
        warrant_id: str,
        sponsor_id: str,
        agent_id: str,
        scopes: Tuple[str, ...],
        purpose: str,
        issued_at: int,
        expires_at: int,
    ) -> str:
        return json.dumps(
            [warrant_id, sponsor_id, agent_id, list(scopes), purpose, int(issued_at), int(expires_at)],
            separators=(",", ":"),
        )

    def _sign(self, body: str) -> str:
        return hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()

    def issue(
        self,
        warrant_id: str,
        sponsor_id: str,
        sponsor_scopes: FrozenSet[str],
        agent_id: str,
        requested_scopes: FrozenSet[str],
        purpose: str,
        ttl_seconds: int = 900,
        now: Optional[int] = None,
    ) -> DelegationWarrant:
        if not requested_scopes:
            raise ValueError("Agent delegation requires at least one explicit scope")
        if not requested_scopes.issubset(sponsor_scopes):
            excess = sorted(requested_scopes - sponsor_scopes)
            raise PermissionError(f"Privilege escalation denied; sponsor lacks scopes: {excess}")
        if ttl_seconds <= 0 or ttl_seconds > self.MAX_TTL_SECONDS:
            raise ValueError(f"TTL must be between 1 and {self.MAX_TTL_SECONDS} seconds")

        issued = int(time.time()) if now is None else now
        expires = issued + ttl_seconds
        ordered_scopes = tuple(sorted(requested_scopes))
        body = self._canonical_body(warrant_id, sponsor_id, agent_id, ordered_scopes, purpose, issued, expires)
        sig = self._sign(body)
        return DelegationWarrant(
            warrant_id=warrant_id,
            sponsor_id=sponsor_id,
            agent_id=agent_id,
            scopes=ordered_scopes,
            purpose=purpose,
            issued_at=issued,
            expires_at=expires,
            signature=sig,
        )

    def verify(
        self,
        warrant: DelegationWarrant,
        required_scope: str,
        now: Optional[int] = None,
        is_sponsor_active: Optional[Callable[[str], bool]] = None,
    ) -> Tuple[bool, str]:
        if warrant.warrant_id in self._revoked:
            return False, "Delegation warrant has been revoked"
        if is_sponsor_active is not None and not is_sponsor_active(warrant.sponsor_id):
            return False, "Human sponsor is no longer active (JML leaver/suspended)"
        current = int(time.time()) if now is None else now
        if current < warrant.issued_at:
            return False, "Delegation warrant not yet valid (future issued_at)"
        if current > warrant.expires_at:
            return False, "Delegation warrant expired"
        body = self._canonical_body(
            warrant.warrant_id,
            warrant.sponsor_id,
            warrant.agent_id,
            warrant.scopes,
            warrant.purpose,
            warrant.issued_at,
            warrant.expires_at,
        )
        expected = self._sign(body)
        if not hmac.compare_digest(expected, warrant.signature):
            return False, "Invalid warrant signature"
        if required_scope not in warrant.scopes:
            return False, f"Scope '{required_scope}' not granted in attenuated warrant"
        return True, "Valid attenuated delegation warrant"
