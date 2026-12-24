from fastapi.testclient import TestClient

from blackbox_api import main
from blackbox_api.llm_harness import LLMHarness

client = TestClient(main.app)


def submit(alert_id: str, process: str = "powershell.exe", **extra) -> dict:
    return client.post(
        "/api/investigate",
        json={
            "alert_id": alert_id,
            "source": "EDR",
            "event_type": "process_execution",
            "process": process,
            "parent_process": "winword.exe",
            "user": "employee01",
            "host": "WORKSTATION-22",
            **extra,
        },
    ).json()


def test_history_keeps_only_the_newest_investigations():
    for index in range(main.MAX_INVESTIGATIONS + 3):
        submit(f"ALRT-{index}")

    payload = client.get("/api/investigations").json()

    assert payload["total"] == main.MAX_INVESTIGATIONS == payload["history_limit"]
    assert payload["items"][0]["alert_id"] == f"ALRT-{main.MAX_INVESTIGATIONS + 2}"
    assert payload["items"][-1]["alert_id"] == "ALRT-3"
    assert client.get("/api/reports/latest").json()["total_investigations"] == main.MAX_INVESTIGATIONS


def test_priority_tie_goes_to_the_newest_even_with_identical_timestamps():
    for alert_id in ("FIRST", "SECOND", "THIRD"):
        submit(alert_id)
    for item in main._investigations:
        item["created_at"] = "2026-01-01T00:00:00+00:00"

    for _ in range(3):
        assert client.get("/api/reports/latest").json()["priority_alert"]["alert_id"] == "THIRD"


def test_critical_outranks_a_newer_high_and_is_counted():
    submit("CRITICAL", "mimikatz.exe")
    submit("HIGH")

    assert client.get("/api/reports/latest").json()["priority_alert"]["alert_id"] == "CRITICAL"
    summary = client.get("/api/investigations").json()["summary"]
    assert summary["high_severity"] == 2
    assert summary["by_severity"] == {"critical": 1, "high": 1, "medium": 0, "low": 0}


def test_report_reveals_provider_activity(monkeypatch, local_provider):
    submit("QUIET")
    assert client.get("/api/reports/latest").json()["safety"]["provider_network_activity_performed"] is False

    monkeypatch.setattr(main, "llm_harness", local_provider.harness())
    result = submit("WITH-PROVIDER", "notepad.exe", enable_llm=True)

    assert result["llm_assistance"]["status"] == "completed"
    assert result["safety"]["provider_network_activity_performed"] is True
    safety = client.get("/api/reports/latest").json()["safety"]
    assert safety["provider_network_activity_performed"] is True
    assert safety["network_activity_performed"] is False


def test_provider_activity_is_false_when_nothing_was_sent(monkeypatch):
    class RefusesBeforeSending:
        uses_network = False

        def complete(self, prompt):
            raise RuntimeError("stopped before any request")

    monkeypatch.setattr(main, "llm_harness", LLMHarness(RefusesBeforeSending(), "p", "m"))

    result = submit("NOT-SENT", enable_llm=True)

    assert result["llm_assistance"]["status"] == "unavailable"
    assert result["safety"]["provider_network_activity_performed"] is False
