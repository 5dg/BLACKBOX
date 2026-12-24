import json
import socket
import threading
import time

import pytest

from blackbox_api import llm_harness
from blackbox_api.llm_harness import OpenAICompatibleProvider
from conftest import API_KEY, PROVIDER_HOST, VALID_BRIEF, completion

ALERT = {
    "alert_id": "ALRT-1",
    "source": "EDR",
    "event_type": "process_execution",
    "process": "powershell.exe",
    "parent_process": "winword.exe",
    "user": "employee01",
    "host": "WORKSTATION-22",
}
PROVIDER_SECRET = "raw-provider-detail"


def analyze(fixture, **kwargs) -> dict:
    result = fixture.harness(**kwargs).analyze(ALERT, {"severity": "high"})
    serialized = json.dumps(result)
    assert API_KEY not in serialized
    assert PROVIDER_SECRET not in serialized
    return result


def test_success(local_provider):
    result = analyze(local_provider)

    assert result["status"] == "completed"
    assert result["error"] is None
    assert result["analysis"] == VALID_BRIEF
    assert result["audit"]["provider_requests_attempted"] == 1
    sent = local_provider.requests[0]
    assert sent["path"] == "/v1/chat/completions"
    assert sent["headers"]["Authorization"] == f"Bearer {API_KEY}"
    assert sent["payload"]["temperature"] == 0
    assert local_provider.dialled == [(PROVIDER_HOST, 443)]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirects_are_refused_and_the_key_goes_nowhere_else(local_provider, status):
    local_provider.respond = lambda handler, _: handler.reply(
        status, headers={"Location": "https://attacker.example/v1/chat/completions"}
    )

    result = analyze(local_provider)

    assert result["status"] == "unavailable"
    assert result["error"]["category"] == "redirect_refused"
    assert len(local_provider.requests) == 1
    assert local_provider.dialled == [(PROVIDER_HOST, 443)]


@pytest.mark.parametrize(
    ("status", "category"),
    [
        (400, "request_rejected"),
        (401, "authentication_failed"),
        (403, "authentication_failed"),
        (404, "request_rejected"),
        (429, "rate_limited"),
        (500, "provider_error"),
        (503, "provider_error"),
    ],
)
def test_error_status_gets_a_safe_category(local_provider, status, category):
    local_provider.respond = lambda handler, _: handler.reply(
        status, f"{PROVIDER_SECRET} {API_KEY}".encode()
    )

    result = analyze(local_provider)

    assert result["status"] == "unavailable"
    assert result["error"]["category"] == category
    assert result["error"]["http_status"] == status
    assert result["analysis"] is None
    assert len(local_provider.requests) == 1


def test_oversized_response(local_provider):
    local_provider.respond = lambda handler, _: handler.reply(
        200, b" " * (llm_harness.MAX_PROVIDER_RESPONSE_BYTES + 1)
    )

    result = analyze(local_provider)

    assert (result["status"], result["error"]["category"]) == ("invalid_output", "response_too_large")


@pytest.mark.parametrize(
    "body",
    [
        b"{not json",
        b"",
        b"[]",
        b"{}",
        b'{"choices": []}',
        b'{"choices": [{"message": {"content": null}}]}',
        b"\xff\xfe",
        b"[" * 30_000,
    ],
)
def test_malformed_provider_envelope(local_provider, body):
    local_provider.respond = lambda handler, _: handler.reply(200, body)

    result = analyze(local_provider)

    assert (result["status"], result["error"]["category"]) == ("invalid_output", "malformed_response")


@pytest.mark.parametrize(
    "content",
    [
        f"{PROVIDER_SECRET} sorry, no JSON",
        "[" * 5_000,
        {**VALID_BRIEF, "extra": "field"},
        {**VALID_BRIEF, "evidence_refs": ["user"]},
        {**VALID_BRIEF, "confidence": "certain"},
    ],
)
def test_model_content_outside_the_schema(local_provider, content):
    local_provider.respond = lambda handler, _: handler.reply(200, completion(content))

    result = analyze(local_provider)

    assert (result["status"], result["error"]["category"]) == ("invalid_output", "invalid_analysis")
    assert result["audit"]["provider_requests_attempted"] == 1


def slow_start(handler, _):
    time.sleep(3)


def slow_headers(handler, _):
    handler.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
    handler.drip(b"a", 0.05, 3)


def slow_body(handler, _):
    handler.send_response(200)
    handler.send_header("Content-Length", "30000")
    handler.end_headers()
    handler.drip(b" ", 0.05, 3)


@pytest.mark.parametrize("behaviour", [slow_start, slow_headers, slow_body])
def test_timeout_bounds_the_whole_exchange(local_provider, behaviour):
    local_provider.respond = behaviour

    started = time.monotonic()
    result = analyze(local_provider, timeout_s=0.6)
    elapsed = time.monotonic() - started

    assert (result["status"], result["error"]["category"]) == ("unavailable", "timeout")
    assert elapsed < 1.5
    deadline = time.monotonic() + 1
    while any(t.name == "blackbox-llm-request" for t in threading.enumerate()):
        assert time.monotonic() < deadline, "request thread outlived its deadline"
        time.sleep(0.02)


def test_slow_name_resolution_is_bounded_and_nothing_is_sent_late(local_provider, monkeypatch):
    connect = socket.create_connection

    def slow_connect(*args, **kwargs):
        time.sleep(0.8)
        return connect(*args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", slow_connect)

    started = time.monotonic()
    result = analyze(local_provider, timeout_s=0.3)

    assert result["error"]["category"] == "timeout"
    assert time.monotonic() - started < 0.7
    time.sleep(0.8)
    assert local_provider.requests == []


def test_environment_proxies_are_ignored(local_provider, monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "HTTP_PROXY"):
        monkeypatch.setenv(name, "http://proxy.example:3128")

    assert analyze(local_provider)["status"] == "completed"
    assert local_provider.dialled == [(PROVIDER_HOST, 443)]


def test_untrusted_certificate_is_refused_before_the_key_is_sent(local_provider, monkeypatch):
    monkeypatch.delenv("SSL_CERT_FILE")

    result = analyze(local_provider)

    assert result["error"]["category"] == "tls_failed"
    assert local_provider.requests == []


def test_connection_failure(local_provider, monkeypatch):
    def refuse(*args, **kwargs):
        raise ConnectionRefusedError(f"{PROVIDER_SECRET}")

    monkeypatch.setattr(socket, "create_connection", refuse)

    result = analyze(local_provider)

    assert result["error"]["category"] == "connection_failed"
    assert result["audit"]["provider_requests_attempted"] == 1


def reject(*names, status=400):
    def respond(handler, payload):
        for name in names:
            if name in payload:
                error = {"error": {"message": f"Unsupported parameter: '{name}'. {PROVIDER_SECRET}"}}
                return handler.reply(status, json.dumps(error).encode())
        handler.reply(200, completion(VALID_BRIEF))

    return respond


@pytest.mark.parametrize("status", [400, 422])
@pytest.mark.parametrize(
    "names", [("temperature",), ("response_format",), ("temperature", "response_format")]
)
def test_rejected_optional_parameters_are_dropped_and_remembered(local_provider, names, status):
    local_provider.respond = reject(*names, status=status)
    harness = local_provider.harness()

    first = harness.analyze(ALERT, {})
    second = harness.analyze(ALERT, {})

    assert first["status"] == second["status"] == "completed"
    assert first["audit"]["provider_requests_attempted"] == 1 + len(names)
    assert second["audit"]["provider_requests_attempted"] == 1
    assert first["audit"]["omitted_parameters"] == sorted(names)
    messages = [sent["payload"]["messages"] for sent in local_provider.requests]
    assert all(entry == messages[0] for entry in messages)


def test_parameter_retry_cannot_loop_and_a_failed_guess_is_not_remembered(local_provider):
    local_provider.respond = lambda handler, _: handler.reply(400, b"temperature response_format")
    harness = local_provider.harness()

    result = harness.analyze(ALERT, {})
    assert result["error"]["category"] == "request_rejected"
    assert len(local_provider.requests) == result["audit"]["provider_requests_attempted"] == 3

    harness.analyze(ALERT, {})
    assert "temperature" in local_provider.requests[3]["payload"]


def test_retries_share_one_deadline(local_provider):
    def respond(handler, payload):
        time.sleep(0.5)
        handler.reply(400, b"temperature response_format")

    local_provider.respond = respond
    started = time.monotonic()

    result = analyze(local_provider, timeout_s=0.8)

    assert result["error"]["category"] == "timeout"
    assert time.monotonic() - started < 1.4


def test_json_in_a_code_fence_is_accepted(local_provider):
    fenced = f"```json\n{json.dumps(VALID_BRIEF)}\n```"
    local_provider.respond = lambda handler, _: handler.reply(200, completion(fenced))

    assert analyze(local_provider)["status"] == "completed"


@pytest.mark.parametrize(
    "overrides",
    [
        {"base_url": "http://llm.example/v1"},
        {"base_url": "https://other.example/v1"},
        {"base_url": "https://llm.example:8443/v1"},
        {"base_url": "https://user@llm.example/v1"},
        {"base_url": "https://127.0.0.1/v1", "allowed_hosts": {"127.0.0.1"}},
        {"base_url": "https://2130706433/v1", "allowed_hosts": {"2130706433"}},
        {"base_url": "https://127.1/v1", "allowed_hosts": {"127.1"}},
        {"base_url": "https://0x7f000001/v1", "allowed_hosts": {"0x7f000001"}},
        {"api_key": "line\nbreak"},
        {"api_key": "clé"},
        {"timeout_s": 0},
        {"allowed_hosts": None},
    ],
)
def test_constructor_stays_strict_and_does_not_echo_the_key(overrides):
    arguments = {
        "base_url": "https://llm.example/v1",
        "api_key": "test-value",
        "model": "m",
        "allowed_hosts": {"llm.example"},
        **overrides,
    }
    with pytest.raises(ValueError) as error:
        OpenAICompatibleProvider(**arguments)
    assert arguments["api_key"] not in str(error.value)
