import pytest

from blackbox_api.normalization import normalize_indicator, parse_process


@pytest.mark.parametrize(
    "raw",
    [
        "powershell.exe",
        "PowerShell.EXE",
        "powershell",
        "  powershell.exe  ",
        '"powershell.exe"',
        "'powershell.exe'",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r'"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"',
        "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
        r"\\?\C:\Windows\System32\powershell.exe",
        r"\Device\HarddiskVolume3\Windows\System32\powershell.exe",
        r"%SystemRoot%\System32\powershell",
        r'"C:\Program Files"\tools\powershell.exe',
        "powershell.exe.",
        "C:powershell.exe",
        "powershell.exe -NoProfile -File C:\\x\\notepad.exe",
        r"C:\Windows\System32\powershell /c C:\x\notepad.exe",
        "powershell -enc AAA/BBB==",
        r'"C:\a b\powershell.exe" -File "C:\x\notepad.exe"',
        "\uff50owershell.exe",
        "power\u200bshell.exe",
    ],
)
def test_process_spellings_share_one_match_key(raw):
    assert parse_process(raw).key == "powershell"


@pytest.mark.parametrize(
    ("raw", "key"),
    [
        (r"C:\powershell.exe\updater.exe", "updater"),
        (r"C:\Program Files (x86)\Foo - Bar\app.exe", "app"),
        (r"C:\Program Files\Foo -Bar\app.exe", "app"),
        ("notpowershell.exe", "notpowershell"),
        ("powershell.exe.bak", "powershell.exe.bak"),
        ("My Tool.exe", "my tool"),
        ("/usr/bin/bash", "bash"),
        ("\\", ""),
        ('"', ""),
    ],
)
def test_process_key_is_the_image_and_nothing_else(raw, key):
    assert parse_process(raw).key == key


@pytest.mark.parametrize(
    "raw",
    [
        "malicious-domain.test",
        "MALICIOUS-Domain.Test",
        "malicious-domain.test.",
        " malicious-domain.test ",
        "malicious-domain[.]test",
        "malicious-domain(.)test",
        "malicious-domain[dot]test",
        "malicious-domain{DOT}test",
        "https://malicious-domain.test/a?b=c#d",
        "hxxp://malicious-domain[.]test/payload",
        "hXXps[:]//malicious-domain[.]test:8443/x",
        "hxxps[://]malicious-domain[.]test",
        "http://user:pw@malicious-domain.test/",
        "malicious-domain.test:443",
        "malicious-domain.test/path",
        "//malicious-domain.test/path",
        "<https://malicious-domain.test>",
        "analyst@malicious-domain[.]test",
        "malicious-domain\u3002test",
    ],
)
def test_indicator_spellings_reduce_to_one_host(raw):
    assert normalize_indicator(raw) == "malicious-domain.test"


@pytest.mark.parametrize(
    ("raw", "host"),
    [
        ("https://good.example/?next=malicious-domain.test", "good.example"),
        ("https://malicious-domain.test@good.example/", "good.example"),
        ("https://[2001:DB8::1]:443/x", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("192[.]0[.]2[.]7:80", "192.0.2.7"),
        ("", None),
        ("   ", None),
        (None, None),
    ],
)
def test_indicator_host_is_the_real_destination(raw, host):
    assert normalize_indicator(raw) == host
