# Zscaler Vulnerability & Compliance Auditor

Read-only configuration assessment for Zscaler **Internet Access (ZIA)**,
**Private Access (ZPA)** and **Client Connector (ZCC)** tenants. Every finding
carries both faces of the same fact: a compliance mapping across six
frameworks, and a CVSS v3.1 score with an exploitability rating and a concrete
attack path.

It runs with **no credentials at all**, against a bundled fixture tenant, and
switches to a live tenant with one environment variable.

```bash
pip install -e .
zscaler-audit scan                      # fixture tenant, no network, no keys
zscaler-audit scan -r pentest           # same scan, pen-test framing
zscaler-audit scan -f html -o report.html
```

Against the bundled fixture tenant:

```
╭────────────── Zscaler Vulnerability & Compliance Audit ──────────────╮
│ Tenant mock-tenant    Cloud zscaler    Auth mock                     │
│ Controls 33   Compliance 48.5%   Risk 85.2/100 (grade F)   Chains 6  │
╰──────────────────────────────────────────────────────────────────────╯
```

Committed samples of all three file formats live in [`docs/samples/`](docs/samples).

---

## Why a mock tenant is the default, not a shortcut

Zscaler has no free tier and no sandbox tenant — API access requires an admin
role on a paid ZIA/ZPA subscription. Building against a fixture is therefore
the only way to write and test this tool without one, so the design makes that
mode first-class rather than a stub:

- The **fixture tenant** (`mock/tenant.py`) is a routing table of realistic API
  payloads, deliberately seeded with a mix of good and bad configuration so
  every control branch is exercised and the report is worth reading.
- The **mock transport** is an `httpx.MockTransport` swapped in beneath the
  same `httpx.AsyncClient` the live client uses. Control code is byte-identical
  in both modes — it never learns which one answered.
- Both **real auth schemes are fully implemented**, not stubbed: the ZIdentity
  OAuth2 client-credentials flow and the legacy per-product scheme, including
  ZIA's time-obfuscated API key derivation. Point `ZSCALER_AUTH_MODE` at a
  tenant and the tool works.

This is the same pattern as testing an AWS auditor under `moto`: the fixture is
the test double, and the production path is real.

---

## Auth modes

| Mode | What it uses | When |
| --- | --- | --- |
| `mock` *(default)* | Bundled fixture tenant | No tenant, demos, CI, control development |
| `oneapi` | ZIdentity OAuth2 client credentials — one bearer token across ZIA/ZPA/ZCC/ZDX | Current Zscaler tenants |
| `legacy` | ZIA `/authenticatedSession` cookie (obfuscated API key) + ZPA `/signin` bearer | Older tenants not yet on ZIdentity |

Copy `.env.example` to `.env` and fill in whichever block applies. Missing
variables are reported by name before any request is made, rather than
surfacing as a 401 midway through a scan.

```bash
zscaler-audit verify-auth --auth-mode oneapi   # probe each product API first
```

### ZIA legacy key obfuscation

`auth.obfuscate_api_key()` reimplements Zscaler's published scheme so the tool
carries no vendor SDK dependency: the last six digits of the epoch-millisecond
timestamp index into the API key, then those six digits halved and zero-padded
index in again at offset +2. The timestamp is injectable, so the derivation is
deterministically testable.

---

## Safety properties

The tool is built so that pointing it at production is boring:

- **Read-only by construction.** The client exposes `get()` and product
  shorthands only. There is a test asserting no `post`/`put`/`patch`/`delete`
  attribute exists — an audit tool that *can* mutate a production SWG tenant is
  a liability.
- **Rate limited.** A token bucket bounds request rate, `Retry-After` is
  honoured, and control concurrency is capped (default 5). An unbounded
  `asyncio.gather` against a live tenant is how an audit becomes an incident.
- **Secrets never render.** Credentials live behind a `Secret` wrapper whose
  `__repr__` and `__str__` redact, so nothing leaks into a traceback, a log
  line, or a report.
- **Sessions are cleaned up.** Legacy mode deletes its ZIA session on exit
  rather than holding a concurrent-session slot until it idles out.
- **One bad control cannot end a scan.** API and unexpected errors become an
  `ERROR` result with context; the remaining controls still run.

---

## Control catalogue

33 controls across three products. IDs are stable (`ZS-<PRODUCT>-<NN>`) and are
never reused for a different assertion, so ticketing and exception registries
can key on them.

```bash
zscaler-audit list-controls
zscaler-audit list-controls -p ZPA --min-severity HIGH
```

**ZIA — inspection (`01–06`)**: TLS inspection enabled; exemption-list scope;
undecryptable traffic fails closed; minimum TLS version; non-HTTP on HTTP/HTTPS
ports; policy evaluated on SSL bypass.

**ZIA — policy (`10–15`)**: malicious-category blocking; no catch-all ALLOW
rule; anonymisers blocked not cautioned; disabled block rules; firewall
default-allow; firewall session logging.

**ZIA — threat (`20–23`)**: sandbox quarantines first-seen files; ATP category
coverage; malware engine coverage and direction; page-risk tolerance.

**ZIA — governance (`30–35`)**: DLP enforces rather than observes; privileged
admins are SSO-only; dormant admin accounts; SAML + SCIM; audit retention and
streaming; admin session timeout.

**ZPA (`01–07`)**: no wildcard wide-port segments; access rules require identity
*and* posture; no data-path bypass; administrative-port segments hardened; IdP
SCIM and SAML request signing; idle re-authentication; connector group
resilience.

**ZCC (`01–04`)**: tamper protection; trusted-network forwarding; both services
enabled; agent version currency.

---

## Attack chain analysis

Individually, most control failures are a ticket. What produces an incident is
a *combination*. The analyzer encodes seven named chains (six of which the
fixture tenant triggers) and fires one only
when **every** member control failed — it never infers a path from a partial
set.

For example, `CHAIN-03 — Credential replay to flat internal network` fires when
`ZS-ZPA-01` **and** `ZS-ZPA-02` both fail: a wildcard segment publishes the
datacenter over the full port range, *and* the rules reaching it require neither
a directory group nor device posture. Either alone is a finding. Together they
reproduce the VPN flat-network problem inside the product bought to remove it.

Chains apply a multiplier to the tenant risk score, capped at +50%.

---

## The two scores

| Score | Meaning | Audience |
| --- | --- | --- |
| **Compliance** | Pass rate over scored controls. Every control weighted equally, because a framework does not weight its own objectives. | Auditors |
| **Risk** | Severity-weighted 0–100 (higher is worse), `WARN` at 40% of a `FAIL`, chains applying a multiplier. | Engineers |

A tenant can be 85% compliant and still carry a critical risk score. That gap
is usually the most useful number in the report.

---

## Framework mappings

Zscaler has no CIS Benchmark of its own the way AWS, Azure and GCP do. What the
frameworks *do* define are control objectives a secure-web-gateway and ZTNA
tenant is expected to satisfy, so each control maps onto those:

NIST SP 800-53 Rev 5 · CIS Critical Security Controls v8 · SOC 2 (TSC 2017) ·
ISO/IEC 27001:2022 · HIPAA Security Rule · PCI DSS v4.0

```bash
zscaler-audit list-frameworks
zscaler-audit framework-report "NIST"
```

---

## Report modes and formats

Two modes over the same scan data:

- `--report-type compliance` — framework coverage, pass/fail, evidence.
- `--report-type pentest` — CVSS-ranked findings, exploitability, attack
  scenarios, ATT&CK technique IDs, chains.

Four formats: `console` (Rich), `json` (SIEM/diff-friendly, includes per
framework coverage), `markdown` (drops into a PR or Confluence), `html`
(self-contained, no external assets, light/dark, safe to email).

```bash
zscaler-audit scan -r pentest -f markdown -o findings.md
zscaler-audit scan -f json | jq '.summary'
zscaler-audit scan -p ZPA -p ZCC --min-severity HIGH
zscaler-audit scan -c ZS-ZIA-01 -c ZS-ZPA-02
```

### CI usage

`scan` exits non-zero when a failure at or above `--fail-on` (default `HIGH`)
is found:

```bash
zscaler-audit scan --auth-mode oneapi --fail-on CRITICAL -f json -o scan.json
```

---

## Development

```bash
pip install -e ".[dev]"
pytest                       # 152 tests, no network
ruff check src tests
bandit -r src
```

Every control is tested twice: against the flawed fixture (expecting a failure)
and against a corrected copy (expecting a pass). A control that cannot pass is
as useless as one that cannot fail. The catalogue itself is tested too — IDs
unique and well-formed, every control carrying a rationale, remediation and
framework mapping, every CVSS vector parsing, and each declared severity within
one band of what its vector implies.

### Adding a control

One file edit, no wiring:

```python
@register
class MyControl(Control):
    control_id = "ZS-ZIA-40"
    title = "..."
    product = Product.ZIA
    severity = Severity.HIGH
    rationale = "..."          # why this matters, not what the setting is
    remediation = "..."        # the actual console path
    frameworks = map_many(NIST="SC-7", CIS="9.3")
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"
    attack_scenario = "..."

    async def check(self, client):
        data = await client.zia("/someEndpoint")
        ...
        return Status.PASS, evidence, ""
```

Add the endpoint's payload to `mock/tenant.py` and the control runs in mock
mode immediately.

---

## Project layout

```
src/zscaler_auditor/
  models.py          Severity, Status, ControlResult, AttackChain, ScanResult
  cvss.py            CVSS v3.1 base score (spec integer Roundup)
  frameworks.py      Six-framework catalogue and mapping helpers
  config.py          Settings, Secret, cloud/base-URL resolution
  auth.py            OneAPI OAuth2 | legacy ZIA+ZPA | mock
  client.py          Read-only async client: rate limit, retry, re-auth
  engine.py          Bounded-concurrency scan orchestration
  mock/              Fixture tenant + httpx MockTransport
  controls/          Control base, registry, and the catalogue
  analysis/          Attack chain correlation, risk scoring
  report/            Console, JSON, Markdown, HTML renderers
  cli.py             Typer CLI
```

## Roadmap

- ZDX control module (monitoring config, probe coverage, alert routing)
- Historical diffing — scan-over-scan configuration drift with a baseline file
- Exception registry: time-boxed, owner-attributed suppressions by control ID
- Zscaler Deception and Cloud Browser Isolation coverage
- OCSF output for direct SIEM ingestion

## License

MIT. Not affiliated with or endorsed by Zscaler, Inc. Product and API names are
trademarks of their respective owners.
