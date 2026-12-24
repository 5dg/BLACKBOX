import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, NamedTuple

from blackbox_api.normalization import ProcessImage, normalize_indicator, parse_process

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
CORROBORATION_BONUS = 0.05
MAX_CONFIDENCE = 0.99
INDICATOR_CATALOG = {"malicious-domain.test": "suspicious"}

DOCUMENT_APPS = {
    "winword", "excel", "powerpnt", "outlook", "olk", "onenote", "onenotem", "msaccess", "mspub",
    "visio", "winproj", "infopath", "excelcnv", "wordconv", "eqnedt32", "wordpad",
    "acrobat", "acrord32", "acrocef", "rdrcef", "foxitreader", "foxitpdfreader", "foxitpdfeditor",
    "foxitphantompdf", "sumatrapdf", "pdfxedit", "pdfxcview", "nitropdf",
    "soffice", "soffice.bin", "swriter", "scalc", "simpress", "wps", "wpp", "hwp", "thunderbird",
}
BROWSERS = {
    "chrome", "chromium", "msedge", "msedgewebview2", "microsoftedge", "microsoftedgecp", "firefox",
    "iexplore", "opera", "brave", "vivaldi", "safari", "waterfox", "librewolf",
}

_SCRIPTING = "Command and Scripting Interpreter"
_POWERSHELL = ("T1059.001", f"{_SCRIPTING}: PowerShell")
_COMMAND_SHELL = ("T1059.003", f"{_SCRIPTING}: Windows Command Shell")
_UNIX_SHELL = ("T1059.004", f"{_SCRIPTING}: Unix Shell")
_PYTHON = ("T1059.006", f"{_SCRIPTING}: Python")
_JAVASCRIPT = ("T1059.007", f"{_SCRIPTING}: JavaScript")
_AUTOIT = ("T1059.010", f"{_SCRIPTING}: AutoHotKey & AutoIT")
_INTERPRETER = ("T1059", _SCRIPTING)
_PROXY = "System Binary Proxy Execution"
_REGSVCS_REGASM = ("T1218.009", f"{_PROXY}: Regsvcs/Regasm")
_LSASS = ("T1003.001", "OS Credential Dumping: LSASS Memory")
_SAM = ("T1003.002", "OS Credential Dumping: Security Account Manager")
_CREDENTIAL_DUMPING = ("T1003", "OS Credential Dumping")
_PASSWORD_STORES = ("T1555", "Credentials from Password Stores")

INTERPRETERS = {
    "powershell": _POWERSHELL,
    "powershell_ise": _POWERSHELL,
    "pwsh": _POWERSHELL,
    "cmd": _COMMAND_SHELL,
    "wscript": _INTERPRETER,
    "cscript": _INTERPRETER,
    "wsl": _INTERPRETER,
    "wt": _INTERPRETER,
    "perl": _INTERPRETER,
    "ruby": _INTERPRETER,
    "php": _INTERPRETER,
    "bash": _UNIX_SHELL,
    "sh": _UNIX_SHELL,
    "python": _PYTHON,
    "python3": _PYTHON,
    "pythonw": _PYTHON,
    "py": _PYTHON,
    "node": _JAVASCRIPT,
    "autoit3": _AUTOIT,
    "autohotkey": _AUTOIT,
}
ABUSED_BINARIES = {
    "mshta": ("T1218.005", f"{_PROXY}: Mshta"),
    "rundll32": ("T1218.011", f"{_PROXY}: Rundll32"),
    "regsvr32": ("T1218.010", f"{_PROXY}: Regsvr32"),
    "msiexec": ("T1218.007", f"{_PROXY}: Msiexec"),
    "installutil": ("T1218.004", f"{_PROXY}: InstallUtil"),
    "regasm": _REGSVCS_REGASM,
    "regsvcs": _REGSVCS_REGASM,
    "cmstp": ("T1218.003", f"{_PROXY}: CMSTP"),
    "odbcconf": ("T1218.008", f"{_PROXY}: Odbcconf"),
    "hh": ("T1218.001", f"{_PROXY}: Compiled HTML File"),
    "control": ("T1218.002", f"{_PROXY}: Control Panel"),
    "mavinject": ("T1218.013", f"{_PROXY}: Mavinject"),
    "msbuild": ("T1127.001", "Trusted Developer Utilities Proxy Execution: MSBuild"),
    "msxsl": ("T1220", "XSL Script Processing"),
    "wmic": ("T1047", "Windows Management Instrumentation"),
    "bitsadmin": ("T1197", "BITS Jobs"),
    "schtasks": ("T1053.005", "Scheduled Task/Job: Scheduled Task"),
    "at": ("T1053.002", "Scheduled Task/Job: At"),
    "forfiles": ("T1202", "Indirect Command Execution"),
    "pcalua": ("T1202", "Indirect Command Execution"),
    "certutil": None,
    "certreq": None,
    "curl": None,
    "csc": None,
    "msdt": None,
    "presentationhost": None,
    "reg": None,
    "sc": None,
    "net": None,
    "net1": None,
    "esentutl": None,
    "vssadmin": None,
}
CREDENTIAL_TOOLS = {
    "mimikatz": _LSASS,
    "mimilove": _LSASS,
    "invoke-mimikatz": _LSASS,
    "safetykatz": _LSASS,
    "sharpkatz": _LSASS,
    "bettersafetykatz": _LSASS,
    "pypykatz": _LSASS,
    "nanodump": _LSASS,
    "dumpert": _LSASS,
    "handlekatz": _LSASS,
    "lsassy": _LSASS,
    "wce": _LSASS,
    "pwdump": _SAM,
    "pwdump6": _SAM,
    "pwdump7": _SAM,
    "pwdump8": _SAM,
    "fgdump": _SAM,
    "samdump2": _SAM,
    "gsecdump": _CREDENTIAL_DUMPING,
    "secretsdump": _CREDENTIAL_DUMPING,
    "quarkspwdump": _CREDENTIAL_DUMPING,
    "lazagne": _PASSWORD_STORES,
}
DUAL_USE_DUMP_TOOLS = {"procdump", "ntdsutil"}

_DESKTOP_APPS = {"notepad", "calc", "calculator", "calculatorapp", "mspaint", "snippingtool"}
BASELINE_CHILDREN = {
    "explorer": _DESKTOP_APPS | BROWSERS | (DOCUMENT_APPS - {"eqnedt32"}),
    "wininit": {"services", "lsass", "lsaiso"},
    "winlogon": {"userinit", "dwm", "logonui"},
    "userinit": {"explorer"},
    "services": {"svchost", "spoolsv", "msmpeng", "searchindexer"},
    "svchost": {"taskhostw", "runtimebroker", "sihost", "ctfmon", "searchhost", "startmenuexperiencehost"},
    **{browser: {browser} for browser in BROWSERS},
    **{app: BROWSERS | {"splwow64"} for app in DOCUMENT_APPS - {"eqnedt32"}},
}

_STANDARD_LOCATION = re.compile(
    r"^(?:\\\\\?\\)?(?:[a-z]:|\\device\\harddiskvolume\d+|%systemdrive%)"
    r"\\(?:windows(?:\\(?:system32|syswow64))?|program files(?: \(x86\))?\\.+)$"
    r"|^%(?:systemroot|windir)%(?:\\(?:system32|syswow64))?$"
    r"|^%programfiles(?:\(x86\))?%\\.+$"
)
_TOOL_NAME_SUFFIX = re.compile(r"(?:\.(?:py|ps1)|[\s_\-]*(?:\(\d+\)|x64|x86|amd64|win32|win64|64a?|32))+$")
_FRIENDLY_NAMES = {
    "winword": "Microsoft Word",
    "excel": "Microsoft Excel",
    "powerpnt": "Microsoft PowerPoint",
    "outlook": "Microsoft Outlook",
    "onenote": "Microsoft OneNote",
    "powershell": "PowerShell",
    "pwsh": "PowerShell",
}


class Event(NamedTuple):
    process: ProcessImage
    parent: ProcessImage
    indicator: str | None
    indicator_entry: str | None


class Match(NamedTuple):
    fields: tuple[str, ...]
    reason: str
    technique: tuple[str, str] | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    confidence: float
    match: Callable[[Event], Match | None]
    risk_factors: tuple[str, ...] = ()
    technique_confidence: str = "high"
    family: str = "process"


def _tool_name(image: ProcessImage) -> str:
    return _TOOL_NAME_SUFFIX.sub("", image.key) or image.key


def _credential_tool(event: Event) -> Match | None:
    matched = [
        (name, image, CREDENTIAL_TOOLS[_tool_name(image)])
        for name, image in (("process", event.process), ("parent_process", event.parent))
        if _tool_name(image) in CREDENTIAL_TOOLS
    ]
    if not matched:
        return None
    names = " and ".join(image.name for _, image, _ in matched)
    return Match(
        tuple(name for name, _, _ in matched),
        f"{names} carries the name of a well-known credential-dumping tool.",
        matched[0][2],
    )


def _dual_use_dump_tool(event: Event) -> Match | None:
    if _tool_name(event.process) not in DUAL_USE_DUMP_TOOLS:
        return None
    return Match(
        ("process",),
        f"{event.process.name} is an administrative tool that can also dump credentials; "
        "its command line is needed to tell which.",
    )


def _parent_chain(parents: set[str], parent_kind: str, children: dict, child_kind: str):
    def match(event: Event) -> Match | None:
        if event.parent.key not in parents or event.process.key not in children:
            return None
        return Match(
            ("parent_process", "process"),
            f"{parent_kind} {event.parent.name} launched {child_kind} {event.process.name}.",
            children[event.process.key],
        )

    return match


def _launched(children: dict, child_kind: str):
    def match(event: Event) -> Match | None:
        if event.process.key not in children:
            return None
        return Match(
            ("process",),
            f"{event.process.name} is {child_kind}; the parent alone does not explain its use.",
            children[event.process.key],
        )

    return match


def _suspicious_indicator(event: Event) -> Match | None:
    if event.indicator_entry is None:
        return None
    return Match(
        ("network_indicator",),
        f"{event.indicator} matches the demo catalog entry {event.indicator_entry}.",
    )


def _baseline_chain(event: Event) -> Match | None:
    if event.process.key not in BASELINE_CHILDREN.get(event.parent.key, ()):
        return None
    if not all(_in_standard_location(image) for image in (event.process, event.parent)):
        return None
    return Match(
        ("parent_process", "process"),
        f"{event.parent.name} launching {event.process.name} is routine Windows behaviour.",
    )


def _in_standard_location(image: ProcessImage) -> bool:
    if not image.directory:
        return True
    return ".." not in image.directory and bool(_STANDARD_LOCATION.match(image.directory))


def _always(event: Event) -> Match:
    return Match(
        ("parent_process", "process"),
        "No catalog rule recognises this process chain, so it stays at medium for review.",
    )


_CHAIN_FACTORS = ("Unexpected process chain", "User-driven execution")
DETECTION_RULES = (
    Rule(
        "BBX-CRED-001", "Credential-dumping tool name", "critical", 0.90, _credential_tool,
        ("Credential-dumping tool name",), "medium",
    ),
    Rule(
        "BBX-CHAIN-001", "Document application launched an interpreter", "high", 0.89,
        _parent_chain(DOCUMENT_APPS, "Document application", INTERPRETERS, "shell or script host"),
        _CHAIN_FACTORS,
    ),
    Rule(
        "BBX-CHAIN-002", "Document application launched a commonly abused binary", "high", 0.85,
        _parent_chain(DOCUMENT_APPS, "Document application", ABUSED_BINARIES, "commonly abused binary"),
        _CHAIN_FACTORS, "medium",
    ),
    Rule(
        "BBX-CHAIN-003", "Browser launched an interpreter or commonly abused binary", "high", 0.75,
        _parent_chain(BROWSERS, "Browser", INTERPRETERS | ABUSED_BINARIES, "interpreter or abused binary"),
        _CHAIN_FACTORS, "medium",
    ),
    Rule(
        "BBX-INTEL-001", "Indicator listed in the demo catalog", "high", 0.70, _suspicious_indicator,
        ("Suspicious network indicator",), family="intelligence",
    ),
    Rule(
        "BBX-CRED-002", "Dual-use dump tool", "medium", 0.65, _dual_use_dump_tool,
        ("Dual-use dump tool",),
    ),
    Rule(
        "BBX-EXEC-001", "Shell or script host launched", "medium", 0.60,
        _launched(INTERPRETERS, "a shell or script host"), ("Shell or script execution",),
    ),
    Rule(
        "BBX-EXEC-002", "Commonly abused Windows binary launched", "medium", 0.60,
        _launched(ABUSED_BINARIES, "a commonly abused Windows binary"),
        ("Commonly abused Windows binary",), "low",
    ),
)
FALLBACK_RULES = (
    Rule("BBX-BASE-001", "Routine process chain", "low", 0.70, _baseline_chain),
    Rule("BBX-DEFAULT-001", "Unrecognised process chain", "medium", 0.55, _always),
)
_TECHNIQUE_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


def evaluate(process: str, parent_process: str, network_indicator: str | None) -> dict[str, Any]:
    indicator = normalize_indicator(network_indicator)
    event = Event(parse_process(process), parse_process(parent_process), indicator, _catalog_entry(indicator))
    fired = [(rule, match) for rule in DETECTION_RULES if (match := rule.match(event))]
    if not fired:
        fired = [next((rule, match) for rule in FALLBACK_RULES if (match := rule.match(event)))]
    fired.sort(key=lambda item: (-SEVERITY_RANK[item[0].severity], -item[0].confidence, item[0].id))

    decisive = fired[0][0]
    bonus = CORROBORATION_BONUS if len({rule.family for rule, _ in fired}) > 1 else 0.0
    submitted = {
        "process": (process, event.process.key),
        "parent_process": (parent_process, event.parent.key),
        "network_indicator": (network_indicator, indicator),
    }
    return {
        "severity": decisive.severity,
        "confidence": round(min(decisive.confidence + bonus, MAX_CONFIDENCE), 2),
        "summary": f"{_display(event.parent, parent_process)} spawned {_display(event.process, process)}.",
        "mitre_mappings": _techniques(fired),
        "intelligence": {
            "indicator": network_indicator,
            "normalized_indicator": indicator,
            "reputation": INDICATOR_CATALOG.get(event.indicator_entry, "unknown"),
            "source": "deterministic-demo-catalog",
        },
        "risk_factors": list(dict.fromkeys(factor for rule, _ in fired for factor in rule.risk_factors))
        + (["Network communication observed"] if indicator else []),
        "matched_rules": [
            {
                "id": rule.id,
                "title": rule.title,
                "severity": rule.severity,
                "confidence": rule.confidence,
                "reason": match.reason,
                "matched_fields": [
                    {"field": name, "value": submitted[name][0], "normalized": submitted[name][1]}
                    for name in match.fields
                ],
            }
            for rule, match in fired
        ],
        "scoring": {
            "severity_from": decisive.id,
            "base_confidence": decisive.confidence,
            "corroboration_bonus": bonus,
        },
    }


def _catalog_entry(indicator: str | None) -> str | None:
    if indicator is None:
        return None
    return next(
        (entry for entry in INDICATOR_CATALOG if indicator == entry or indicator.endswith(f".{entry}")),
        None,
    )


def _display(image: ProcessImage, submitted: str) -> str:
    return _FRIENDLY_NAMES.get(image.key, submitted)


def _techniques(fired: list[tuple[Rule, Match]]) -> list[dict[str, str]]:
    mappings: dict[str, dict[str, str]] = {}
    for rule, match in fired:
        if match.technique is None:
            continue
        technique_id, technique_name = match.technique
        current = mappings.get(technique_id)
        if current is None or (
            _TECHNIQUE_CONFIDENCE_RANK[rule.technique_confidence]
            > _TECHNIQUE_CONFIDENCE_RANK[current["confidence"]]
        ):
            mappings[technique_id] = {
                "technique_id": technique_id,
                "technique_name": technique_name,
                "confidence": rule.technique_confidence,
            }
    return list(mappings.values())
