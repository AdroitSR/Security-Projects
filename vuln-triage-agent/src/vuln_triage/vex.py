"""Emit OpenVEX v0.2.0 documents from gated triage results."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from .models import Finding, TriageResult, TriageStatus

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

STATUS_MAP = {
    TriageStatus.AFFECTED: "affected",
    TriageStatus.NOT_AFFECTED: "not_affected",
    TriageStatus.NEEDS_HUMAN: "under_investigation",
}


def oci_purl(image: str, digest: str) -> str:
    repo = image.split("@", 1)[0].rsplit(":", 1)[0]
    name = repo.rsplit("/", 1)[-1]
    return f"pkg:oci/{name}@{digest.replace(':', '%3A')}?repository_url={repo}"


def statement(result: TriageResult, finding: Finding) -> dict:
    product: dict = {"@id": oci_purl(finding.image, finding.image_digest)}
    if finding.purl:
        product["subcomponents"] = [{"@id": finding.purl}]

    stmt: dict = {
        "vulnerability": {"name": finding.cve},
        "products": [product],
        "status": STATUS_MAP[result.status],
    }
    if result.status == TriageStatus.NOT_AFFECTED:
        stmt["justification"] = result.justification.value if result.justification else None
        stmt["impact_statement"] = result.rationale
    elif result.status == TriageStatus.AFFECTED:
        stmt["action_statement"] = result.recommended_action or "No fix available; apply mitigations."
    else:
        stmt["status_notes"] = "; ".join(result.gate_reasons) or result.rationale
    return stmt


def build_document(results: list[TriageResult], findings: dict[str, Finding], author: str) -> dict:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    statements = [statement(r, findings[r.finding_id]) for r in results]
    doc_hash = hashlib.sha256(repr(sorted(r.natural_key for r in results)).encode()).hexdigest()[:16]
    return {
        "@context": OPENVEX_CONTEXT,
        "@id": f"https://openvex.dev/docs/vuln-triage-agent/{doc_hash}",
        "author": author,
        "timestamp": now,
        "version": 1,
        "statements": statements,
    }
