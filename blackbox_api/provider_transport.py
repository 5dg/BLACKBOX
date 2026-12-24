import contextlib
import http.client
import io
import socket
import ssl
import time
from collections.abc import Iterator
from urllib.request import Request


class _DeadlineReader(io.RawIOBase):
    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        self._sock.settimeout(_remaining(self._deadline))
        return self._sock.recv_into(buffer)


class _DeadlineSocket:
    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline

    def sendall(self, data) -> None:
        self._sock.settimeout(_remaining(self._deadline))
        self._sock.sendall(data)

    def makefile(self, mode: str) -> io.BufferedReader:
        return io.BufferedReader(_DeadlineReader(self._sock, self._deadline))

    def close(self) -> None:
        # http.client closes this before the body is read; send_once closes the real socket.
        pass


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


@contextlib.contextmanager
def send_once(request: Request, timeout: float) -> Iterator[http.client.HTTPResponse]:
    if request.type != "https":
        raise ValueError("Only HTTPS provider requests are supported.")
    deadline = time.monotonic() + timeout
    connection = http.client.HTTPSConnection(
        request.host, timeout=timeout, context=ssl.create_default_context()
    )
    connection.connect()
    real_socket = connection.sock
    try:
        connection.sock = _DeadlineSocket(real_socket, deadline)
        connection.request(
            request.get_method(),
            request.selector,
            body=request.data,
            headers={**dict(request.header_items()), "Connection": "close"},
        )
        yield connection.getresponse()
    finally:
        real_socket.close()
