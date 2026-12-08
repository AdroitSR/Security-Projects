# vuln-triage-agent

LLM-assisted triage for container vulnerability findings. It takes Trivy scan output and
decides, per image, whether each finding actually matters in that deployment. The output is
an OpenVEX document. Every LLM verdict passes through deterministic guardrails, and the whole
pipeline is scored against a hand-labeled golden set.

## Design rule

Code does everything deterministic. The LLM does only the parts that need judgment.

```
Trivy JSON
  │
  1. normalize.py   parse + exact dedup on (image digest, CVE, package, version)     code
  2. enrich.py      CISA KEV, FIRST EPSS, asset context (exposure, runtime packages)  code
  3. triagers.py    verdict: affected / not_affected / needs_human + VEX justification LLM
  4. guards.py      evidence must exist, justification must be supported,            code
                    fix version must be real, risk-based human review gates
  5. vex.py         OpenVEX v0.2.0 (needs_human -> under_investigation)              code
  6. eval.py        golden-set scoring, raw vs gated, failure log                    code
```

## Guardrails (guards.py)

| Check | What it catches |
|---|---|
| Evidence citation | Verdict cites a field that is not in the input (hallucinated evidence) |
| Justification support | `vulnerable_code_not_in_execute_path` when runtime data is unknown, or when the package is loaded |
| Remediation grounding | Recommended upgrade does not use the scanner's known fixed version |
| Confidence floor | Low-confidence automatic decisions |
| Risk gates | `not_affected` on a KEV-listed or CRITICAL finding always goes to a human |

The asymmetry is deliberate. Calling a real vulnerability `not_affected` is the expensive
error, so the gates trade some human review time to keep that number at zero.

## Metrics (eval.py)

- **false_not_affected**: findings cleared by the triager that a human labeled affected. The headline number.
- **human_review_rate**: share of findings routed to people. The cost side.
- **auto_decided_accuracy**: accuracy on the findings the system decided on its own.
- Per-class precision and recall, a confusion map, and `failures.jsonl` with a `failure_type` column to fill in during review.

Each metric is reported twice: **raw** (what the model said) and **gated** (after guardrails), so you can see what the gates fix and what they cost.

## Starter golden set

`golden/labels.jsonl` has 9 labeled findings across two images, chosen to cover the cases that break naive triage:

| Case | Example |
|---|---|
| Duplicate across scan targets | log4j-core found in two jars in the same image, merged into one finding |
| Same CVE, different verdict per image | curl CVE-2023-38545: not loaded in checkout-api, used by report-worker's entrypoint |
| KEV-listed but not reachable | libwebp CVE-2023-4863 in a service with no image processing |
| Runtime data unknown | report-worker has `runtime_loaded_packages: null`, so execute-path claims are not allowed |
| CRITICAL the distro will not fix | zlib CVE-2023-45853 in MiniZip, which the distro package does not ship |
| Exploit preconditions need judgment | Spring4Shell on an executable jar instead of a WAR |
| Server-side bug in a client-only job | HTTP/2 Rapid Reset in a worker with no listening ports |

The scan data, digests, distro package versions and EPSS values in `fixtures/` are
illustrative. Run `vuln-triage refresh` for live KEV and EPSS data. Grow the golden set to
100 or more findings from real scans of public images before quoting any numbers.

Baseline (severity plus KEV rules) on the starter set: accuracy 0.22. It flags 5 findings as
affected that the labels say are not, because rules cannot reason about runtime context.
That gap is what the LLM triager has to close without raising false_not_affected.

## Usage

```bash
pip install -e ".[gemini,dev]"
pytest

# rules baseline, no API key needed
vuln-triage eval --scan fixtures/checkout-api.trivy.json --scan fixtures/report-worker.trivy.json \
  --assets fixtures/assets.yaml --triager baseline

# Gemini triager
export GEMINI_API_KEY=...
vuln-triage eval --scan fixtures/checkout-api.trivy.json --scan fixtures/report-worker.trivy.json \
  --assets fixtures/assets.yaml --triager gemini:gemini-2.5-flash

# real scans
trivy image --format json -o scans/nginx.json nginx:1.25
vuln-triage refresh --scan scans/nginx.json
vuln-triage run --scan scans/nginx.json --assets my-assets.yaml --triager gemini --out out/vex.json
```

## Next steps

1. Label 100+ findings from real Trivy scans of 5 to 10 public images.
2. Run baseline vs Gemini, fill in `failure_type` on every failure, and write up the top three failure modes.
3. Root-cause grouping: cluster findings fixed by one base image bump.
4. Check remediation against OSV, not only the scanner's fixed version.
5. Package golden cases as Harbor tasks so any agent can be benchmarked on them.
