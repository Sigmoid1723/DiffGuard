"""Human-only HMAC-SHA256 single-use exemption grants for DiffGuard."""

from __future__ import annotations

import time
import uuid

from diffguard.core.canonical import constant_time_equals, hmac_sha256_canonical
from diffguard.core.types import ExemptionGrant


class ExemptionGrantService:
    """Issues and verifies single-use human-signed exemption grants."""

    def __init__(self, secret_key: bytes) -> None:
        if not secret_key:
            raise ValueError("secret_key must be non-empty")
        self._secret_key = secret_key
        self._consumed_grant_ids: set[str] = set()

    @staticmethod
    def _signing_payload(
        *,
        grant_id: str,
        approver: str,
        reason: str,
        patch_hash: str,
        policy_hash: str,
        expires_at: float,
    ) -> dict[str, object]:
        return {
            "grant_id": grant_id,
            "approver": approver,
            "reason": reason,
            "patch_hash": patch_hash,
            "policy_hash": policy_hash,
            "expires_at": expires_at,
        }

    def issue_grant(
        self,
        *,
        approver: str,
        reason: str,
        patch_hash: str,
        policy_hash: str,
        ttl_seconds: float = 300.0,
        now: float | None = None,
    ) -> ExemptionGrant:
        """Issue a human-signed exemption grant bound to exact patch and policy hashes."""
        if not approver.startswith("human:"):
            raise ValueError("Exemption grants must be issued by a human approver ('human:<id>')")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        current = time.time() if now is None else now
        grant_id = f"grant-{uuid.uuid4().hex[:16]}"
        expires_at = current + ttl_seconds
        payload = self._signing_payload(
            grant_id=grant_id,
            approver=approver,
            reason=reason,
            patch_hash=patch_hash,
            policy_hash=policy_hash,
            expires_at=expires_at,
        )
        sig = hmac_sha256_canonical(self._secret_key, payload)
        return ExemptionGrant(
            grant_id=grant_id,
            approver=approver,
            reason=reason,
            patch_hash=patch_hash,
            policy_hash=policy_hash,
            expires_at=expires_at,
            signature=sig,
        )

    def verify_and_consume(
        self,
        grant: ExemptionGrant,
        *,
        patch_hash: str,
        policy_hash: str,
        now: float | None = None,
    ) -> tuple[bool, str | None]:
        """Verify grant authenticity, binding, expiry, and single-use replay status."""
        if not grant.approver.startswith("human:"):
            return False, "Grant approver must start with 'human:'"
        if grant.grant_id in self._consumed_grant_ids:
            return False, f"Grant '{grant.grant_id}' has already been consumed"
        current = time.time() if now is None else now
        if current > grant.expires_at:
            return False, f"Grant '{grant.grant_id}' has expired"
        if not constant_time_equals(grant.patch_hash, patch_hash):
            return False, "Grant patch_hash does not match evaluated patch"
        if not constant_time_equals(grant.policy_hash, policy_hash):
            return False, "Grant policy_hash does not match active policy"

        payload = self._signing_payload(
            grant_id=grant.grant_id,
            approver=grant.approver,
            reason=grant.reason,
            patch_hash=grant.patch_hash,
            policy_hash=grant.policy_hash,
            expires_at=grant.expires_at,
        )
        expected_sig = hmac_sha256_canonical(self._secret_key, payload)
        if not constant_time_equals(grant.signature, expected_sig):
            return False, "Invalid grant signature"

        self._consumed_grant_ids.add(grant.grant_id)
        return True, None
