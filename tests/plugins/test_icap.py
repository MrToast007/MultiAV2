"""ICAP engine: request building, verdict headers, and a round trip to a fake ICAP server."""
import socket
import threading

import pytest

from multiav_plugin.process import EngineError
from multiav_plugin.results import Detection
from tests.plugins.conftest import load_engine

CLEAN_REPLY = b"ICAP/1.0 204 No Content\r\nISTag: \"sig-1\"\r\n\r\n"
INFECTED_REPLY = (b"ICAP/1.0 200 OK\r\nISTag: \"sig-1\"\r\n"
                  b"X-Infection-Found: Type=0; Resolution=2; Threat=Eicar-Test-Signature;\r\n"
                  b"Encapsulated: res-hdr=0, res-body=45\r\n\r\n"
                  b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n0\r\n\r\n")
OPTIONS_REPLY = (b"ICAP/1.0 200 OK\r\nService: \"ESET File Security\"\r\nISTag: \"27000\"\r\n"
                 b"Methods: RESPMOD\r\nEncapsulated: null-body=0\r\n\r\n")


class FakeIcapServer:
    """Answers one canned reply per connection after the request (and chunked body) arrived."""

    def __init__(self, reply):
        self.reply = reply
        self.requests = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        connection, _address = self.listener.accept()
        with connection:
            data = b""
            # a non-empty chunked body ends with CRLF + zero-size chunk; OPTIONS has no body
            while not (data.endswith(b"\r\n0\r\n\r\n") or (data.startswith(b"OPTIONS") and data.endswith(b"\r\n\r\n"))):
                chunk = connection.recv(65536)
                if not chunk:
                    break
                data += chunk
            self.requests.append(data)
            connection.sendall(self.reply)

    def close(self):
        self.listener.close()


@pytest.fixture
def icap():
    return load_engine("icap")


@pytest.fixture
def client():
    load_engine("icap")
    import icap_client
    return icap_client


def serve(monkeypatch, reply, mode="respmod"):
    server = FakeIcapServer(reply)
    monkeypatch.setenv("ICAP_URL", "icap://127.0.0.1:{0}/scan".format(server.port))
    monkeypatch.setenv("ICAP_MODE", mode)
    return server


def test_clean_file_should_be_reported_clean(icap, monkeypatch, tmp_path):
    sample = tmp_path / "clean.txt"
    sample.write_bytes(b"hello")
    server = serve(monkeypatch, CLEAN_REPLY)

    assert icap.scan(str(sample), 10) == Detection(False)
    request = server.requests[0]
    assert request.startswith(b"RESPMOD icap://127.0.0.1:")
    assert b"Encapsulated: req-hdr=0, res-hdr=" in request
    assert request.endswith(b"5\r\nhello\r\n0\r\n\r\n")
    server.close()


def test_infected_file_should_name_the_threat(icap, monkeypatch, tmp_path):
    sample = tmp_path / "eicar.com"
    sample.write_bytes(b"x" * 100000)
    server = serve(monkeypatch, INFECTED_REPLY, mode="reqmod")

    assert icap.scan(str(sample), 10) == Detection(True, "Eicar-Test-Signature")
    assert server.requests[0].startswith(b"REQMOD ")
    server.close()


def test_options_should_report_service_and_istag(icap, monkeypatch):
    server = serve(monkeypatch, OPTIONS_REPLY)
    assert icap.engine_version() == "ESET File Security 27000"
    server.close()


def test_unreachable_server_should_be_a_scan_error(icap, monkeypatch, tmp_path):
    sample = tmp_path / "x"
    sample.write_bytes(b"x")
    closed = socket.create_server(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    monkeypatch.setenv("ICAP_URL", "icap://127.0.0.1:{0}/scan".format(port))

    with pytest.raises(EngineError, match="cannot connect"):
        icap.scan(str(sample), 5)
    assert icap.engine_version() == "-"


def test_missing_url_should_explain_the_config(icap, monkeypatch, tmp_path):
    sample = tmp_path / "x"
    sample.write_bytes(b"x")
    monkeypatch.delenv("ICAP_URL", raising=False)
    with pytest.raises(EngineError, match="URL"):
        icap.scan(str(sample), 5)


@pytest.mark.parametrize("headers, expected", [
    ({"x-infection-found": "Type=0; Resolution=2; Threat=Win.Test.EICAR_HDB-1;"}, "Win.Test.EICAR_HDB-1"),
    ({"x-violations-found": "1\neicar.com\nEICAR test file\n0\n2"}, "EICAR test file"),
    ({"x-virus-id": "EICAR_Test"}, "EICAR_Test"),
    ({"x-virus-name": "Eicar"}, "Eicar"),
    ({}, ""),
])
def test_threat_headers_from_different_vendors(client, headers, expected):
    assert client.threat_name(client.IcapResponse(200, "OK", headers, 200)) == expected


def test_block_page_without_threat_header_counts_as_detection(client):
    response = client.IcapResponse(200, "OK", {}, 403)
    assert client.threat_name(response) == "blocked by ICAP server (HTTP 403)"


def test_server_error_status_should_not_be_read_as_clean(icap, client):
    with pytest.raises(EngineError, match="404"):
        icap.verdict(client.IcapResponse(404, "Service not found"))


@pytest.mark.parametrize("url, expected", [
    ("icap://av.local/avscan", ("av.local", 1344, "/avscan", False)),
    ("icaps://av.local:9999/x?profile=1", ("av.local", 9999, "/x?profile=1", True)),
])
def test_parse_url(client, url, expected):
    target = client.parse_url(url)
    assert (target.host, target.port, target.service, target.use_tls) == expected


@pytest.mark.parametrize("url", ["http://av.local/", "icap://", "av.local:1344"])
def test_parse_url_should_reject_non_icap_urls(client, url):
    with pytest.raises(client.IcapError):
        client.parse_url(url)


def test_file_name_with_spaces_and_crlf_is_escaped_in_encapsulated_headers(client):
    target = client.parse_url("icap://av.local/scan")
    head = client.build_request_head(target, "respmod", "/malware/evil name\r\nX-Injected: 1", 3)
    assert b"X-Injected: 1" not in head
    assert b"GET /evil%20name%0D%0AX-Injected%3A%201 HTTP/1.1" in head


@pytest.mark.parametrize("data, complete", [
    (b"ICAP/1.0 204 No Content\r\n\r\n", True),
    (b"ICAP/1.0 200 OK\r\nEncapsulated: null-body=0\r\n\r\n", True),
    (b"ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, res-body=20\r\n\r\n", False),
    (b"ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, res-body=20\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", True),
])
def test_head_is_complete(client, data, complete):
    assert client.head_is_complete(data) is complete
