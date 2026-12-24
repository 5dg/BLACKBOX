"""BLACKBOX: safe, deterministic security investigation API."""

from datetime import datetime, timezone
from typing import Literal

from fastapi import FastAPI, status
from pydantic import BaseModel, Field

from blackbox_api.llm_harness import LLMHarness, build_harness_from_environment, describe_error
from blackbox_api.rules import SEVERITY_RANK, evaluate

MAX_INVESTIGATIONS = 100

app = FastAPI(title="BLACKBOX", version="0.1.0")
_investigations: list[dict] = []
llm_harness: LLMHarness | None = build_harness_from_environment()


class InvestigationRequest(BaseModel):
    alert_id: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=64)
    event_type: Literal["process_execution"]
    process: str = Field(min_length=1, max_length=260)
    parent_process: str = Field(min_length=1, max_length=260)
    user: str = Field(min_length=1, max_length=128)
    host: str = Field(min_length=1, max_length=255)
    network_indicator: str | None = Field(default=None, max_length=255)
    enable_llm: bool = False


@app.get("/api/health")
def health() -> dict:
    """Expose the operational mode without overstating platform capability."""
    return {
        "status": "operational",
        "service": "blackbox",
        "mode": "analysis_only",
        "live_connectors_enabled": False,
    }


@app.post("/api/investigate", status_code=status.HTTP_201_CREATED)
def investigate(alert: InvestigationRequest) -> dict:
    """Analyze submitted telemetry without executing any host or network action."""
    investigation = {
        "alert_id": alert.alert_id,
        "source": alert.source,
        "event_type": alert.event_type,
        "process": alert.process,
        "parent_process": alert.parent_process,
        "user": alert.user,
        "host": alert.host,
        **evaluate(alert.process, alert.parent_process, alert.network_indicator),
        "status": "open",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "safety": {
            "analysis_only": True,
            "host_activity_performed": False,
            "network_activity_performed": False,
            "provider_network_activity_performed": False,
            "note": "BLACKBOX analyzes submitted telemetry only; it never executes endpoint actions.",
        },
    }
    if alert.enable_llm and llm_harness:
        assistance = llm_harness.analyze(alert.model_dump(), investigation)
        investigation["llm_assistance"] = assistance
        investigation["safety"]["provider_network_activity_performed"] = (
            assistance["audit"]["provider_requests_attempted"] > 0
        )
    elif alert.enable_llm:
        investigation["llm_assistance"] = {
            "status": "disabled",
            "provider": None,
            "model": None,
            "analysis": None,
            "error": describe_error("not_configured"),
            "audit": {"reason": "No LLM provider is configured."},
        }
    _investigations.append(investigation)
    del _investigations[:-MAX_INVESTIGATIONS]
    return investigation


@app.get("/api/investigations")
def list_investigations() -> dict:
    """Return newest-first investigations and analyst-facing queue metrics."""
    items = list(reversed(_investigations))
    return {
        "total": len(items),
        "history_limit": MAX_INVESTIGATIONS,
        "items": items,
        "summary": {
            "high_severity": sum(item["severity"] in ("high", "critical") for item in items),
            "by_severity": {
                severity: sum(item["severity"] == severity for item in items)
                for severity in SEVERITY_RANK
            },
            "open_investigations": sum(item["status"] == "open" for item in items),
            "analysis_mode": "submitted_telemetry_only",
        },
    }


@app.get("/api/reports/latest")
def latest_report() -> dict:
    """Produce an analyst-review report from stored, submitted telemetry."""
    newest_first = list(reversed(_investigations))
    priority_alert = max(
        newest_first, key=lambda item: SEVERITY_RANK[item["severity"]], default=None
    )
    return {
        "portfolio_status": "analyst_review_required",
        "total_investigations": len(newest_first),
        "priority_alert": priority_alert,
        "recommendations": [
            "Validate the process lineage against approved business activity.",
            "Review related endpoint and network telemetry before containment decisions.",
        ],
        "safety": {
            "analysis_only": True,
            "host_activity_performed": False,
            "network_activity_performed": False,
            "provider_network_activity_performed": any(
                item["safety"]["provider_network_activity_performed"] for item in newest_first
            ),
            "note": "Recommendations require human validation; BLACKBOX does not perform response actions.",
        },
    }
