"""Score triage results against a hand-labeled golden set.

The headline number is false_not_affected: findings the triager cleared that a
human labeled affected. That is the error that gets a company breached, so it is
reported separately from overall accuracy and tracked before and after gating.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .models import Finding, TriageResult, TriageStatus

CLASSES = [s.value for s in TriageStatus]


def golden_key(finding: Finding) -> str:
    return f"{finding.image}|{finding.cve}|{finding.package}"


def load_golden(path: Path) -> dict[str, dict]:
    rows = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line:
            row = json.loads(line)
            rows[row["key"]] = row
    return rows


@dataclass
class Report:
    triager: str
    stage: str
    n: int
    accuracy: float
    false_not_affected: int
    human_review_rate: float
    auto_decided_accuracy: float | None
    per_class: dict[str, dict[str, float]] = field(default_factory=dict)
    confusion: dict[str, int] = field(default_factory=dict)


def score(pairs: list[tuple[str, str]], triager: str, stage: str) -> Report:
    n = len(pairs)
    correct = sum(1 for g, p in pairs if g == p)
    confusion = Counter(f"{g}->{p}" for g, p in pairs)
    per_class = {}
    for c in CLASSES:
        tp = sum(1 for g, p in pairs if g == c and p == c)
        pred = sum(1 for _, p in pairs if p == c)
        gold = sum(1 for g, _ in pairs if g == c)
        per_class[c] = {
            "precision": round(tp / pred, 3) if pred else 0.0,
            "recall": round(tp / gold, 3) if gold else 0.0,
            "support": gold,
        }
    auto = [(g, p) for g, p in pairs if p != TriageStatus.NEEDS_HUMAN.value]
    return Report(
        triager=triager,
        stage=stage,
        n=n,
        accuracy=round(correct / n, 3) if n else 0.0,
        false_not_affected=confusion.get("affected->not_affected", 0),
        human_review_rate=round(sum(1 for _, p in pairs if p == "needs_human") / n, 3) if n else 0.0,
        auto_decided_accuracy=round(sum(1 for g, p in auto if g == p) / len(auto), 3) if auto else None,
        per_class=per_class,
        confusion=dict(confusion),
    )


def evaluate(
    results: list[TriageResult], findings: dict[str, Finding], golden: dict[str, dict]
) -> tuple[list[Report], list[dict]]:
    raw_pairs, gated_pairs, failures = [], [], []
    for r in results:
        f = findings[r.finding_id]
        gold = golden.get(golden_key(f))
        if gold is None:
            continue
        expected = gold["expected"]
        raw_pairs.append((expected, r.raw_status.value))
        gated_pairs.append((expected, r.status.value))
        if r.status.value != expected or r.raw_status.value != expected:
            failures.append(
                {
                    "key": golden_key(f),
                    "expected": expected,
                    "raw": r.raw_status.value,
                    "gated": r.status.value,
                    "justification": r.justification.value if r.justification else None,
                    "gate_reasons": r.gate_reasons,
                    "rationale": r.rationale,
                    "gold_notes": gold.get("notes"),
                    "failure_type": None,
                }
            )
    triager = results[0].triager if results else "none"
    return [score(raw_pairs, triager, "raw"), score(gated_pairs, triager, "gated")], failures


def write_reports(reports: list[Report], failures: list[dict], out_dir: Path) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "metrics.json").write_text(json.dumps([asdict(r) for r in reports], indent=2))
    with (out_dir / "failures.jsonl").open("w") as fh:
        for row in failures:
            fh.write(json.dumps(row) + "\n")
