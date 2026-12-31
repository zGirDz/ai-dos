from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any, Dict, Iterable, Mapping


PROOF_SCHEMA_VERSION = 2
PROOF_TYPE = "LOCAL_RUNTIME_HEALTH"
FORBIDDEN_REQUIRED_PROOF_TYPES = frozenset(
    {
        "BOOLEAN_PROBE",
        "DECLARED_STATUS_ONLY",
        "PROBE_EXCEPTION",
    }
)


def _digest_payload(
    proof_nonce: str,
    checked_at: str,
    components: Mapping[str, str],
    unhealthy_components: Iterable[str],
    component_evidence: Mapping[str, Any],
) -> str:
    canonical = json.dumps(
        {
            "proof_nonce": proof_nonce,
            "checked_at": checked_at,
            "components": {
                str(name): str(status)
                for name, status in sorted(components.items())
            },
            "unhealthy_components": sorted(
                str(name) for name in unhealthy_components
            ),
            "component_evidence": component_evidence,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_runtime_health_proof(
    components: Mapping[str, str],
    unhealthy_components: Iterable[str],
    checked_at: str,
    required_components: Iterable[str],
    component_evidence: Mapping[str, Any] | None = None,
) -> Dict[str, Any]:
    normalized_components = {
        str(name): str(status).strip().upper()
        for name, status in components.items()
    }
    normalized_unhealthy = sorted(
        str(name) for name in unhealthy_components
    )
    required = {str(name) for name in required_components}
    proof_nonce = secrets.token_urlsafe(24)
    names = sorted(normalized_components)
    normalized_evidence = (
        {
            str(name): dict(evidence)
            for name, evidence in component_evidence.items()
            if isinstance(evidence, Mapping)
        }
        if isinstance(component_evidence, Mapping)
        else {
            name: {
                "healthy": status == "HEALTHY",
                "check_type": "DECLARED_STATUS_ONLY",
            }
            for name, status in normalized_components.items()
        }
    )
    return {
        "schema_version": PROOF_SCHEMA_VERSION,
        "proof_type": PROOF_TYPE,
        "proof_nonce": proof_nonce,
        "checked_at": str(checked_at),
        "component_names": names,
        "component_count": len(names),
        "coverage_complete": required.issubset(normalized_components),
        "evidence_count": len(normalized_evidence),
        "runtime_evidence_sha256": _digest_payload(
            proof_nonce,
            str(checked_at),
            normalized_components,
            normalized_unhealthy,
            normalized_evidence,
        ),
    }


def verify_runtime_health_proof(
    payload: Mapping[str, Any],
    required_components: Iterable[str],
) -> bool:
    proof = payload.get("health_proof")
    components = payload.get("components")
    unhealthy = payload.get("unhealthy_components")
    checked_at = payload.get("checked_at")
    component_evidence = payload.get("component_evidence")
    if (
        not isinstance(proof, dict)
        or not isinstance(components, dict)
        or not isinstance(unhealthy, list)
        or not isinstance(checked_at, str)
        or not isinstance(component_evidence, dict)
    ):
        return False
    if (
        proof.get("schema_version") != PROOF_SCHEMA_VERSION
        or proof.get("proof_type") != PROOF_TYPE
    ):
        return False
    proof_nonce = proof.get("proof_nonce")
    if not isinstance(proof_nonce, str) or len(proof_nonce) < 24:
        return False
    component_names = sorted(str(name) for name in components)
    if proof.get("component_names") != component_names:
        return False
    if proof.get("component_count") != len(component_names):
        return False
    if set(component_evidence) != set(component_names):
        return False
    if proof.get("evidence_count") != len(component_evidence):
        return False
    required = {str(name) for name in required_components}
    for name, status in components.items():
        evidence = component_evidence.get(str(name))
        if not isinstance(evidence, dict):
            return False
        check_type = str(evidence.get("check_type", "")).strip().upper()
        if not check_type:
            return False
        if (
            str(name) in required
            and check_type in FORBIDDEN_REQUIRED_PROOF_TYPES
        ):
            return False
        if evidence.get("healthy") is not (
            str(status).strip().upper() == "HEALTHY"
        ):
            return False
    coverage_complete = required.issubset(components)
    if proof.get("coverage_complete") is not coverage_complete:
        return False
    if proof.get("checked_at") != checked_at:
        return False
    expected = _digest_payload(
        proof_nonce,
        checked_at,
        {
            str(name): str(status).strip().upper()
            for name, status in components.items()
        },
        [str(name) for name in unhealthy],
        component_evidence,
    )
    supplied = proof.get("runtime_evidence_sha256")
    return bool(
        isinstance(supplied, str)
        and hmac.compare_digest(supplied, expected)
    )
