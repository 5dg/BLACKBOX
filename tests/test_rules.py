import pytest
from fastapi.testclient import TestClient

from blackbox_api.main import app
from blackbox_api.rules import SEVERITY_RANK

client = TestClient(app)


def investigate(parent: str, process: str, indicator: str | None = None) -> dict:
    response = client.post(
        "/api/investigate",
        json={
            "alert_id": "ALRT-RULES",
            "source": "EDR",
            "event_type": "process_execution",
            "process": process,
            "parent_process": parent,
            "user": "employee01",
            "host": "WORKSTATION-22",
            "network_indicator": indicator,
        },
    )
    assert response.status_code == 201
    return response.json()


def rule_ids(result: dict) -> list[str]:
    return [rule["id"] for rule in result["matched_rules"]]


def techniques(result: dict) -> list[str]:
    return [mapping["technique_id"] for mapping in result["mitre_mappings"]]


@pytest.mark.parametrize("parent", ["winword.exe", "EXCEL.EXE", "powerpnt", "outlook.exe", "AcroRd32.exe", "soffice.bin"])
@pytest.mark.parametrize("child", ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "python.exe"])
def test_document_application_launching_an_interpreter_is_high(parent, child):
    result = investigate(parent, child)

    assert result["severity"] == "high"
    assert result["confidence"] == 0.89
    assert rule_ids(result)[0] == "BBX-CHAIN-001"
    assert result["risk_factors"][:2] == ["Unexpected process chain", "User-driven execution"]


@pytest.mark.parametrize("child", ["mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"])
def test_document_application_launching_an_abused_binary_is_high(child):
    result = investigate("excel.exe", child)

    assert result["severity"] == "high"
    assert rule_ids(result)[0] == "BBX-CHAIN-002"


@pytest.mark.parametrize("parent", ["chrome.exe", "msedge.exe", "firefox.exe"])
@pytest.mark.parametrize("child", ["powershell.exe", "cmd.exe", "mshta.exe"])
def test_browser_launching_an_interpreter_or_abused_binary_is_high(parent, child):
    result = investigate(parent, child)

    assert result["severity"] == "high"
    assert rule_ids(result)[0] == "BBX-CHAIN-003"


@pytest.mark.parametrize(
    "tool",
    ["mimikatz.exe", "MIMIKATZ", r"C:\Temp\mimikatz_x64.exe", "mimikatz (1).exe", "lazagne.exe", "secretsdump.py", "pwdump7.exe"],
)
def test_credential_dumping_tool_names_are_critical(tool):
    result = investigate("explorer.exe", tool)

    assert result["severity"] == "critical"
    assert "BBX-CRED-001" in rule_ids(result)
    assert result["mitre_mappings"]


def test_credential_dumping_tool_is_recognised_as_the_parent():
    result = investigate("mimikatz.exe", "cmd.exe")

    assert result["severity"] == "critical"
    rule = result["matched_rules"][0]
    assert [match["field"] for match in rule["matched_fields"]] == ["parent_process"]


def test_dual_use_dump_tool_is_medium_without_a_technique():
    result = investigate("cmd.exe", "procdump64.exe")

    assert result["severity"] == "medium"
    assert "BBX-CRED-002" in rule_ids(result)
    assert result["mitre_mappings"] == []


@pytest.mark.parametrize(
    ("parent", "process"),
    [
        ("explorer.exe", "notepad.exe"),
        (r"C:\Windows\explorer.exe", r"C:\Windows\System32\notepad.exe"),
        ("services.exe", "svchost.exe"),
        ("explorer.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ("outlook.exe", "msedge.exe"),
    ],
)
def test_benign_baseline_chains_are_low(parent, process):
    result = investigate(parent, process)

    assert result["severity"] == "low"
    assert rule_ids(result) == ["BBX-BASE-001"]


@pytest.mark.parametrize(
    "process",
    [
        r"C:\Users\employee01\Downloads\notepad.exe",
        r"C:\Windows\Temp\notepad.exe",
        r"C:\Windows\System32\..\Temp\notepad.exe",
        r"\\fileserver\share\Windows\System32\notepad.exe",
        r"Downloads\notepad.exe",
    ],
)
def test_baseline_does_not_vouch_for_a_familiar_name_in_an_unusual_place(process):
    result = investigate("explorer.exe", process)

    assert result["severity"] == "medium"
    assert rule_ids(result) == ["BBX-DEFAULT-001"]


def test_unknown_chain_reports_the_default_rule():
    result = investigate("vendor-agent.exe", "custom-tool.exe")

    assert (result["severity"], result["confidence"]) == ("medium", 0.55)
    assert rule_ids(result) == ["BBX-DEFAULT-001"]
    assert result["summary"] == "vendor-agent.exe spawned custom-tool.exe."


@pytest.mark.parametrize("process", ["powershell.exe", "pwsh.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"])
@pytest.mark.parametrize("parent", ["explorer.exe", "winword.exe", "chrome.exe", "custom.exe"])
def test_powershell_is_mapped_whenever_it_is_the_launched_process(parent, process):
    assert techniques(investigate(parent, process)) == ["T1059.001"]


@pytest.mark.parametrize(
    ("process", "expected"),
    [
        ("cmd.exe", ["T1059.003"]),
        ("mshta.exe", ["T1218.005"]),
        ("certutil.exe", []),
        ("notepad.exe", []),
        ("custom-tool.exe", []),
    ],
)
def test_other_techniques_are_mapped_only_when_a_rule_supports_them(process, expected):
    assert techniques(investigate("explorer.exe", process)) == expected


def test_paths_match_but_the_submitted_text_is_preserved():
    parent = r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"'
    process = r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"

    result = investigate(parent, process)

    assert result["severity"] == "high"
    assert (result["parent_process"], result["process"]) == (parent, process)
    assert result["summary"] == "Microsoft Word spawned PowerShell."
    assert result["matched_rules"][0]["matched_fields"] == [
        {"field": "parent_process", "value": parent, "normalized": "winword"},
        {"field": "process", "value": process, "normalized": "powershell"},
    ]
    assert result["matched_rules"][0]["reason"]


def test_suspicious_indicator_raises_severity_and_is_explained():
    raw = "hxxps://Malicious-Domain[.]test./login"

    clean = investigate("explorer.exe", "notepad.exe")
    flagged = investigate("explorer.exe", "notepad.exe", raw)

    assert clean["severity"] == "low"
    assert flagged["severity"] == "high"
    assert rule_ids(flagged) == ["BBX-INTEL-001"]
    assert flagged["intelligence"]["indicator"] == raw
    assert flagged["intelligence"]["normalized_indicator"] == "malicious-domain.test"
    assert flagged["intelligence"]["reputation"] == "suspicious"


def test_suspicious_indicator_corroborates_a_process_rule():
    alone = investigate("winword.exe", "powershell.exe")
    corroborated = investigate("winword.exe", "powershell.exe", "malicious-domain.test")

    assert corroborated["confidence"] == pytest.approx(alone["confidence"] + 0.05)
    assert corroborated["scoring"]["corroboration_bonus"] == 0.05


@pytest.mark.parametrize(
    ("indicator", "reputation"),
    [
        ("cdn.malicious-domain.test", "suspicious"),
        ("notmalicious-domain.test", "unknown"),
        ("malicious-domain.test.good.example", "unknown"),
        ("https://good.example/malicious-domain.test", "unknown"),
    ],
)
def test_catalog_entry_covers_the_domain_and_its_subdomains_only(indicator, reputation):
    assert investigate("a.exe", "b.exe", indicator)["intelligence"]["reputation"] == reputation


@pytest.mark.parametrize("indicator", [None, "malicious-domain.test", "good.example"])
@pytest.mark.parametrize("process", ["powershell.exe", "mshta.exe", "mimikatz.exe", "notepad.exe", "custom.exe"])
@pytest.mark.parametrize("parent", ["winword.exe", "chrome.exe", "explorer.exe", "custom.exe"])
def test_severity_and_confidence_can_be_recomputed_from_the_rules(parent, process, indicator):
    result = investigate(parent, process, indicator)
    rules = result["matched_rules"]

    top = max(SEVERITY_RANK[rule["severity"]] for rule in rules)
    base = max(rule["confidence"] for rule in rules if SEVERITY_RANK[rule["severity"]] == top)
    kinds = {rule["id"].split("-")[1] == "INTEL" for rule in rules}
    assert SEVERITY_RANK[result["severity"]] == top
    assert result["confidence"] == pytest.approx(base + (0.05 if len(kinds) == 2 else 0))
    assert result["scoring"]["severity_from"] == rules[0]["id"]
