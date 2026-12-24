import contextlib
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import trustme

from blackbox_api import main
from blackbox_api.llm_harness import LLMHarness, OpenAICompatibleProvider

PROVIDER_HOST = "llm.example"
API_KEY = "sk-test-do-not-leak"
VALID_BRIEF = {
    "summary": "The process lineage merits validation.",
    "hypotheses": ["A document may have started a script."],
    "missing_evidence": ["Command-line telemetry"],
    "analyst_questions": ["Is this lineage expected?"],
    "confidence": "medium",
    "evidence_refs": ["process", "parent_process"],
}


@pytest.fixture(autouse=True)
def isolated_history():
    main._investigations.clear()
    yield
    main._investigations.clear()


def completion(content) -> bytes:
    if not isinstance(content, str):
        content = json.dumps(content)
    return json.dumps({"choices": [{"message": {"content": content}}]}).encode()


class LocalProvider:
    def __init__(self, certificate) -> None:
        self.requests: list[dict] = []
        self.dialled: list[tuple] = []
        self.respond = lambda handler, payload: handler.reply(200, completion(VALID_BRIEF))
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                payload = json.loads(raw)
                fixture.requests.append(
                    {"path": self.path, "headers": dict(self.headers), "payload": payload}
                )
                with contextlib.suppress(OSError):
                    fixture.respond(self, payload)

            do_GET = do_POST

            def reply(self, status, body=b"", headers=None):
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def drip(self, chunk: bytes, interval: float, total: float):
                stop = time.monotonic() + total
                while time.monotonic() < stop:
                    self.wfile.write(chunk)
                    self.wfile.flush()
                    time.sleep(interval)

            def log_message(self, *args):
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        certificate.configure_cert(context)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        self.thread.start()

    def provider(self, timeout_s: float = 5, **kwargs) -> OpenAICompatibleProvider:
        return OpenAICompatibleProvider(
            base_url=f"https://{PROVIDER_HOST}/v1",
            api_key=API_KEY,
            model="test-model",
            timeout_s=timeout_s,
            allowed_hosts={PROVIDER_HOST},
            **kwargs,
        )

    def harness(self, **kwargs) -> LLMHarness:
        return LLMHarness(self.provider(**kwargs), "openai_compatible", "test-model")

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture(scope="session")
def test_ca():
    return trustme.CA()


@pytest.fixture
def local_provider(test_ca, tmp_path, monkeypatch):
    ca_file = tmp_path / "ca.pem"
    test_ca.cert_pem.write_to_path(ca_file)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))
    fixture = LocalProvider(test_ca.issue_cert(PROVIDER_HOST))
    port = fixture.server.server_address[1]
    real_connect = socket.create_connection

    def connect_locally(address, *args, **kwargs):
        fixture.dialled.append(address)
        return real_connect(("127.0.0.1", port), *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", connect_locally)
    yield fixture
    fixture.close()
