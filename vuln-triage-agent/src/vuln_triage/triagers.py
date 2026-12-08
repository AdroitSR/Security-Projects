"""Step 3: triagers. Each one maps a TriageInput to an LLMVerdict.

BaselineTriager is the traditional severity-plus-KEV policy. It exists so the
eval can answer the question an interviewer will ask: does the LLM beat rules?
"""

from __future__ import annotations

import json
import os
from typing import Protocol

from pydantic import ValidationError

from .models import LLMVerdict, Severity, TriageInput, TriageStatus

SYSTEM_PROMPT = """You are a vulnerability triage engineer. For one scanner finding, decide whether
the image is actually affected in its deployment context, and output a VEX-style verdict.

Rules:
1. Use only the facts in the INPUT block. Do not rely on outside knowledge of the
   deployment. You may use general knowledge of the CVE itself (affected component,
   preconditions for exploitation).
2. status must be one of: affected, not_affected, needs_human.
3. not_affected requires a justification and direct evidence for it:
   - vulnerable_code_not_in_execute_path needs asset.runtime_loaded_packages to be a
     list that does NOT contain the package. If that field is null, runtime data is
     unknown and you must not use this justification.
   - inline_mitigations_already_exist needs a specific entry in asset.compensating_controls
     that blocks this CVE's attack path.
   - vulnerable_code_cannot_be_controlled_by_adversary needs a stated reason in the
     input that attacker input cannot reach the vulnerable code.
4. Calling a truly affected finding not_affected is the worst possible error. If the
   evidence is incomplete or the CVE's exploit preconditions cannot be checked from the
   input, return needs_human.
5. evidence is a list of the exact input field names you relied on, such as
   "asset.internet_facing" or "enrichment.in_kev". Only cite fields that exist.
6. For affected findings, recommended_action names the concrete fix. Only cite a fixed
   version that appears in finding.fixed_version. If it is null, say no fix is available
   and suggest a mitigation instead.
7. confidence is your probability that the status is correct.
"""


class Triager(Protocol):
    name: str

    def triage(self, item: TriageInput) -> LLMVerdict: ...


class BaselineTriager:
    """Severity and KEV only. Never says not_affected, which is the honest limit of rules."""

    name = "baseline"

    def triage(self, item: TriageInput) -> LLMVerdict:
        f, e = item.finding, item.enrichment
        if e.in_kev or f.severity in (Severity.CRITICAL, Severity.HIGH):
            evidence = ["finding.severity"] + (["enrichment.in_kev"] if e.in_kev else [])
            return LLMVerdict(
                status=TriageStatus.AFFECTED,
                evidence=evidence,
                confidence=0.8,
                rationale=f"Severity {f.severity.value}, KEV={e.in_kev}.",
                recommended_action=f"Upgrade {f.package} to {f.fixed_version}" if f.fixed_version else None,
            )
        return LLMVerdict(
            status=TriageStatus.NEEDS_HUMAN,
            evidence=["finding.severity"],
            confidence=0.5,
            rationale=f"Severity {f.severity.value} and not in KEV; rules cannot decide.",
        )


def render_input(item: TriageInput) -> str:
    return "INPUT\n" + json.dumps(item.evidence_fields(), indent=2, default=str)


class GeminiTriager:
    """Gemini with structured output. Needs GEMINI_API_KEY or GOOGLE_API_KEY in the environment."""

    def __init__(self, model: str = "gemini-2.5-flash", temperature: float = 0.0, max_retries: int = 1):
        from google import genai

        if not (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")):
            raise RuntimeError("Set GEMINI_API_KEY to use the Gemini triager")
        self.client = genai.Client()
        self.model = model
        self.temperature = temperature
        self.max_retries = max_retries
        self.name = f"gemini:{model}"

    def triage(self, item: TriageInput) -> LLMVerdict:
        from google.genai import types

        config = types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            temperature=self.temperature,
            response_mime_type="application/json",
            response_schema=LLMVerdict,
        )
        last_error: Exception | None = None
        for _ in range(self.max_retries + 1):
            resp = self.client.models.generate_content(
                model=self.model, contents=render_input(item), config=config
            )
            if isinstance(resp.parsed, LLMVerdict):
                return resp.parsed
            try:
                return LLMVerdict.model_validate_json(resp.text or "")
            except ValidationError as exc:
                last_error = exc
        return LLMVerdict(
            status=TriageStatus.NEEDS_HUMAN,
            evidence=[],
            confidence=0.0,
            rationale=f"Model output failed schema validation: {last_error}",
        )


def get_triager(name: str) -> Triager:
    if name == "baseline":
        return BaselineTriager()
    if name.startswith("gemini"):
        model = name.split(":", 1)[1] if ":" in name else "gemini-2.5-flash"
        return GeminiTriager(model=model)
    raise ValueError(f"Unknown triager: {name}")
