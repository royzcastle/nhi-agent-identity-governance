"""Zero-Standing-Privilege (ZSP) Just-in-Time PAM elevation state machine."""
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass
class JITElevationRequest:
    request_id: str
    requester_id: str
    target_resource: str
    privilege_role: str
    ticket_ref: str
    duration_minutes: int
    status: str = "PENDING"  # PENDING | ACTIVE | REVOKED | REJECTED
    approver_id: Optional[str] = None
    activated_at: Optional[int] = None
    expires_at: Optional[int] = None
    session_recording_enabled: bool = True


class JITPAMController:
    MAX_MINUTES = 240

    def __init__(self):
        self._requests: Dict[str, JITElevationRequest] = {}

    def request_access(
        self,
        request_id: str,
        requester_id: str,
        target_resource: str,
        privilege_role: str,
        ticket_ref: str,
        duration_minutes: int = 60,
    ) -> JITElevationRequest:
        if not ticket_ref or not ticket_ref.startswith(("CHG-", "INC-")):
            raise ValueError("Valid change/incident ticket reference (CHG-/INC-) is mandatory")
        if duration_minutes <= 0 or duration_minutes > self.MAX_MINUTES:
            raise ValueError(f"JIT lease must be 1..{self.MAX_MINUTES} minutes")
        req = JITElevationRequest(
            request_id=request_id,
            requester_id=requester_id,
            target_resource=target_resource,
            privilege_role=privilege_role,
            ticket_ref=ticket_ref,
            duration_minutes=duration_minutes,
        )
        self._requests[request_id] = req
        return req

    def approve(self, request_id: str, approver_id: str, now: int) -> Tuple[bool, str]:
        req = self._requests.get(request_id)
        if not req or req.status != "PENDING":
            return False, "Request not found or not pending"
        if approver_id == req.requester_id:
            req.status = "REJECTED"
            return False, "Self-approval blocked by dual-control policy"
        req.approver_id = approver_id
        req.status = "ACTIVE"
        req.activated_at = now
        req.expires_at = now + req.duration_minutes * 60
        return True, f"JIT privilege active until epoch {req.expires_at} with session recording"

    def check_active(self, request_id: str, now: int) -> bool:
        req = self._requests.get(request_id)
        if not req or req.status != "ACTIVE":
            return False
        if req.expires_at is not None and now > req.expires_at:
            req.status = "REVOKED"
            return False
        return True
