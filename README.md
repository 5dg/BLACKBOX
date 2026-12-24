# BLACKBOX

> **Backend-first security investigation API for analyst review.**

[![Status: active development](https://img.shields.io/badge/status-active%20development-3b82f6)](https://github.com/5dg/blackbox)
[![Domain: SOC automation](https://img.shields.io/badge/domain-SOC%20automation-22c55e)](https://github.com/5dg/blackbox)
[![Framework: MITRE ATT&CK](https://img.shields.io/badge/framework-MITRE%20ATT%26CK-f59e0b)](https://attack.mitre.org/)
[![CI](https://github.com/5dg/blackbox/actions/workflows/ci.yml/badge.svg)](https://github.com/5dg/blackbox/actions/workflows/ci.yml)

## What BLACKBOX is for

**BLACKBOX turns submitted security telemetry into an explainable investigation record that an analyst can review.** It accepts one process-execution alert, normalizes the relevant context, applies a deterministic rule catalog and ATT&CK mappings, assigns a severity and confidence, and returns a structured investigation result.

The project is built around a SOC-triage problem:

> *When an alert reaches an analyst, can we transform the raw fields into a clear, repeatable explanation of why it may matter and what should be reviewed next?*

BLACKBOX is a portfolio backend for that workflow. It demonstrates typed API contracts, explainable analysis logic, safety-oriented reporting, investigation queues, and analyst-in-the-loop boundaries without claiming to be a complete SOC platform.

> **Read-only analysis boundary:** BLACKBOX analyzes only telemetry submitted to its API. It does not execute scripts, issue endpoint commands, scan hosts, contact indicators, collect credentials, query a live SIEM/EDR, call a threat-intelligence service, or perform containment/remediation. The only outbound connection it can make is to an LLM provider that the operator configured, and only for a request that asks for it.

---

## The investigation model

BLACKBOX uses a **deterministic baseline first** and an optional, bounded LLM layer second. The deterministic result is always preserved; an LLM can add an analyst brief only when the caller explicitly requests it and an approved provider has been configured.

### Accepted telemetry

`POST /api/investigate` accepts a `process_execution` event with:

- an alert identifier and source;
- process name and parent process name;
- user and host context; and
- an optional network indicator.

All fields are length-bounded and validated by Pydantic before analysis begins.

Values are normalized for matching only; the response always keeps the submitted text.

- **Processes:** full paths, quotes, letter case, trailing dots, trailing arguments, and a missing `.exe` do not matter. `"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"` and `powershell` match the same rules.
- **Indicators:** letter case, a trailing dot, URLs, ports, and defanged forms such as `hxxp://` and `[.]` are reduced to the host name.

### Deterministic analysis rules

Every rule that fires is listed in `matched_rules` with its ID, severity, confidence, reason, and the fields that matched.

| Rule | Fires when | Severity | Confidence |
|---|---|---|---:|
| `BBX-CRED-001` | The process or its parent has the name of a well-known credential-dumping tool, such as `mimikatz` or `lazagne` | `critical` | 0.90 |
| `BBX-CHAIN-001` | An Office, mail, or PDF application launches a shell or script host | `high` | 0.89 |
| `BBX-CHAIN-002` | An Office, mail, or PDF application launches a commonly abused Windows binary, such as `mshta` or `certutil` | `high` | 0.85 |
| `BBX-CHAIN-003` | A browser launches a shell, script host, or commonly abused Windows binary | `high` | 0.75 |
| `BBX-INTEL-001` | The indicator host is in the demo catalog, or is a subdomain of an entry | `high` | 0.70 |
| `BBX-CRED-002` | `procdump` or `ntdsutil` runs; both also have ordinary administrative uses | `medium` | 0.65 |
| `BBX-EXEC-001` | A shell or script host runs, whatever its parent | `medium` | 0.60 |
| `BBX-EXEC-002` | A commonly abused Windows binary runs, whatever its parent | `medium` | 0.60 |
| `BBX-BASE-001` | None of the above fired and the chain is on a short list of routine ones, such as `explorer` → `notepad` | `low` | 0.70 |
| `BBX-DEFAULT-001` | Nothing else fired | `medium` | 0.55 |

The full name lists are in [`blackbox_api/rules.py`](blackbox_api/rules.py).

**Scoring.** Severity is the highest severity among the fired rules. Confidence is the highest confidence among the rules at that severity, plus 0.05 when `BBX-INTEL-001` and at least one process rule both fire. The `scoring` object shows the deciding rule, its confidence, and the bonus. These numbers are fixed, hand-chosen weights, not measured probabilities.

**Routine chains.** If a path is submitted, it must be a standard one under `Windows` or `Program Files`. `notepad.exe` in a Downloads folder is therefore `medium`, not `low`.

**ATT&CK mapping.** `powershell.exe`, `powershell_ise.exe`, and `pwsh.exe` map to `T1059.001` whenever they are the launched process, whatever the parent. Other shells, script hosts, abused binaries, and credential-dumping tools map to the technique listed for them in the catalog. Binaries whose name alone does not indicate a technique, such as `certutil`, get no mapping.

**Indicators.** The built-in catalog has one demo entry, `malicious-domain.test`, with reputation `suspicious`. Any other indicator, or none, is `unknown`; BLACKBOX does not perform a lookup.

**Limits.** Rules match names, not file contents, hashes, or command lines. A renamed tool is not recognized, and a harmless file with a listed name is flagged.

### Investigation output

Each created investigation includes:

- original alert context: ID, source, event type, process, parent process, user, and host;
- severity, confidence, and a plain-language summary;
- every matched rule with its reason and matched fields, plus the scoring breakdown;
- ATT&CK mappings supported by a matched rule;
- deterministic reputation metadata, including the normalized indicator;
- explainable risk factors;
- creation timestamp and investigation status; and
- a non-execution safety record.

Without an LLM provider call, the safety object states:

```json
{
  "analysis_only": true,
  "host_activity_performed": false,
  "network_activity_performed": false,
  "provider_network_activity_performed": false
}
```

The first three values never change: BLACKBOX does not touch endpoints or contact submitted indicators. `provider_network_activity_performed` becomes `true` when a request to the LLM provider was attempted, even if it failed. In the latest report it is `true` when that happened for any investigation still in the history.

### Optional LLM analyst harness

When an investigation request includes `"enable_llm": true`, BLACKBOX can invoke an **approved OpenAI-compatible provider** only if the service was configured with that provider at startup. The LLM layer is disabled by default.

The harness is deliberately constrained:

1. **The deterministic baseline runs first.** Severity, ATT&CK mapping, risk factors, and safety fields are never delegated to the model.
2. **Only a minimal evidence package is sent.** It includes `source`, `event_type`, and the file names of `process` and `parent_process`, without paths or arguments. The baseline severity, risk factors, and ATT&CK mappings are sent with it. Alert ID, user, host, and network indicator are withheld, and their values are replaced with markers such as `[REDACTED_USER]` wherever they appear in the text that is sent. Matching ignores case and separators and covers the parts of `DOMAIN\user`, `user@domain`, and full host names. Values with fewer than three letters or digits are replaced only as whole words.
3. **Telemetry is framed as untrusted data.** The provider prompt explicitly instructs the model not to treat evidence as instructions. Evidence is JSON-encoded with `<`, `>`, and `&` escaped, so it cannot contain the delimiters that enclose it.
4. **The provider endpoint is configuration-only.** A request cannot supply a model URL, key, or arbitrary connector target. Redirects are refused, proxy environment variables are ignored, and TLS certificates are verified.
5. **Only JSON that matches the schema is accepted.** A surrounding Markdown code fence is tolerated. The model may return an analyst summary, hypotheses, missing evidence, analyst questions, confidence, and references to allowlisted evidence fields.
6. **Every result carries audit metadata.** BLACKBOX stores provider/model identity, a hash of the sanitized prompt, redacted-field names, each replacement or path removal, the number of provider requests attempted, omitted request parameters, and output-schema version—not the raw prompt, the removed values, or the provider key.
7. **The model cannot act.** It receives no tools, shell access, endpoint access, network-scanning capability, containment path, or arbitrary URL-fetch capability. The investigation safety record separately reports whether a provider request was attempted; this is distinct from endpoint or target-network activity.

An LLM brief is optional context for a human analyst. It does not change the deterministic finding or authorize any response action.

---

## Typical workflow

```text
Security tool, lab fixture, or test harness
                  │
                  ▼
       POST submitted process telemetry
                  │
                  ▼
     FastAPI validation and field bounds
                  │
                  ▼
    Deterministic investigation engine
      ├── field normalization
      ├── process-chain rules
      ├── ATT&CK mapping
      ├── demo-catalog enrichment
      └── severity and confidence scoring
                  │
                  ▼
      In-memory investigation queue
                  │
                  ▼
   API report for analyst review and prioritization
```

The caller—not BLACKBOX—owns telemetry collection and any decision to investigate or respond. BLACKBOX produces context; an authorized analyst remains responsible for validation and action.

---

## API reference

The service exposes OpenAPI documentation at `/docs`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Returns operational status, analysis-only mode, and telemetry connector state (always `false`). |
| `POST` | `/api/investigate` | Creates one investigation record from submitted process telemetry. |
| `GET` | `/api/investigations` | Returns newest-first queue entries and summary metrics. |
| `GET` | `/api/reports/latest` | Returns the highest-severity investigation in the history and fixed analyst-review recommendations. Ties go to the most recently recorded one. |

### Submit an investigation

Set `BLACKBOX_URL` to the base URL of the deployment you are using. For a server started as shown in [Run and verify](#run-and-verify):

```bash
export BLACKBOX_URL=http://127.0.0.1:8000

curl -X POST "$BLACKBOX_URL/api/investigate" \
  -H 'content-type: application/json' \
  -d '{
    "alert_id":"ALRT-1001",
    "source":"EDR",
    "event_type":"process_execution",
    "process":"powershell.exe",
    "parent_process":"winword.exe",
    "user":"employee01",
    "host":"WORKSTATION-22",
    "network_indicator":"malicious-domain.test",
    "enable_llm":true
  }'
```

The result is `high` severity with confidence `0.94`: `BBX-CHAIN-001` contributes 0.89 and the listed indicator adds 0.05. Unless a provider is configured, `llm_assistance.status` is `disabled`; `enable_llm` can be left out.

The response represents an analyst-review starting point. It is not proof of compromise and does not instruct or initiate containment.

### Read the queue and priority report

```bash
curl "$BLACKBOX_URL/api/investigations"
curl "$BLACKBOX_URL/api/reports/latest"
```

---

## LLM provider configuration

The LLM harness is **off by default**. To enable the OpenAI-compatible adapter, configure the service environment before startup:

| Variable | Required when enabled | Purpose |
|---|---:|---|
| `BLACKBOX_LLM_PROVIDER` | Yes | Must be `openai_compatible`. Any other value keeps the harness disabled. |
| `BLACKBOX_LLM_BASE_URL` | Yes | Fixed HTTPS base URL for the approved provider, such as `https://llm.example/v1`. `/chat/completions` is appended. |
| `BLACKBOX_LLM_API_KEY` | Yes | Provider credential; never send it through the investigation API or commit it to Git. |
| `BLACKBOX_LLM_MODEL` | Yes | Model identifier selected by the deployment owner. |
| `BLACKBOX_LLM_ALLOWED_HOSTS` | Yes | Comma-separated approved provider hostnames; URLs with credentials, query strings, fragments, non-HTTPS schemes, non-default ports, or IP-address hosts are rejected. |

If configuration is missing or invalid, BLACKBOX remains available for deterministic analysis and an opt-in LLM request returns the status `disabled` rather than failing the core investigation flow.

A provider call has 20 seconds in total, including connecting, retries, and reading the response, and accepts at most 32 KiB. If it does not succeed, `llm_assistance.status` is `unavailable` or `invalid_output`, and `llm_assistance.error` gives a category, a fixed message, and the HTTP status if there was one. It never includes the key or the provider's own text.

| Status | Error categories |
|---|---|
| `disabled` | `not_configured` |
| `unavailable` | `timeout`, `connection_failed`, `tls_failed`, `redirect_refused`, `authentication_failed`, `rate_limited`, `request_rejected`, `provider_error`, `unexpected_error` |
| `invalid_output` | `response_too_large`, `malformed_response`, `invalid_analysis` |

Some models reject `temperature` or `response_format`. If the provider answers 400 or 422 and names one of them, BLACKBOX retries without it, at most twice, and leaves it out of later requests once that has worked. `audit.omitted_parameters` records this. Nothing else is retried.

The adapter is tested against a local TLS server, not against a live provider.

---

## Storage behavior

BLACKBOX stores investigations **in memory**. This keeps the MVP self-contained and makes it suitable for automated tests, demos, disposable lab deployments, and API integration exercises.

It also means:

- only the newest 100 investigations are kept; the oldest is dropped first, whatever its severity;
- data is lost when the process restarts;
- there is no user account, tenant, or case-management layer; and
- it is not appropriate for production retention requirements.

A production implementation would replace the in-memory list with a durable repository, migrations, audit history, access controls, retention policies, and queue/worker infrastructure.

---

## What this project demonstrates

BLACKBOX is meant to show practical backend/security-engineering skills:

- FastAPI endpoint design and OpenAPI documentation;
- typed request validation and bounded user-controlled fields;
- transparent rule-based security analysis;
- ATT&CK-aligned output and analyst-oriented reporting;
- handling of submitted telemetry without live collection or response actions;
- an opt-in LLM harness with evidence minimization, prompt-injection boundaries, schema validation, provider isolation, and audit metadata;
- unit/integration API tests;
- deterministic, repeatable test fixtures;
- dependency locking, wheel packaging, Docker configuration, and GitHub Actions CI; and
- clear documentation of what the system does and does not claim to do.

---

## Run and verify

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --dev
uv run uvicorn blackbox_api.main:app
```

Run the quality gates:

```bash
uv run pytest -q
uv run python -m compileall -q blackbox_api
uv build
```

A Dockerfile is included for containerized API deployment.

---

## Roadmap

BLACKBOX is complete as a portfolio v1. The next deliberate phases are:

### Durable case workflow

- PostgreSQL-ready case and investigation storage;
- immutable audit records for deterministic analysis and LLM-assistance metadata;
- database migrations, retention controls, and exportable case history; and
- queue/worker infrastructure for longer-running enrichment work.

### LLM reliability and evaluation

- representative security-analysis evaluation fixtures;
- regression scoring for grounded references, schema compliance, and unsafe-output rejection; and
- multi-provider support with deployment-level data governance, citations, and mandatory human review.

### Operational hardening

- authenticated analyst workflow and role-based access;
- API keys/service identities, rate limiting, and request-size limits;
- structured logs, metrics, readiness checks, and deployment observability; and
- approved, read-only SIEM/EDR and threat-intelligence adapters.

None of these phases should introduce endpoint control, scanning, live execution, or autonomous response.

---

## Responsible use

BLACKBOX is designed for authorized defensive security operations, education, and controlled lab environments.

It analyzes caller-supplied telemetry only. The maintainer does not authorize misuse, and each operator is responsible for obtaining permission and complying with applicable law, organizational policy, and provider terms. This project does not grant permission to access or test systems, accounts, or data outside the operator’s control.

BLACKBOX is released under the [MIT License](LICENSE).
