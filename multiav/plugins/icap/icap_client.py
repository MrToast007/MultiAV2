"""Minimal ICAP (RFC 3507) client: send a file in a RESPMOD/REQMOD request, read the verdict.

Antivirus servers that speak ICAP (ESET File Security, Bitdefender Security Server,
WithSecure Atlant, Sophos SAVDI, Kaspersky Scan Engine, Skyhigh Web Gateway, c-icap
with ClamAV, ...) report a detection in one of a few de-facto headers, or by
replacing the scanned content with a block page.
"""
import os
import socket
import ssl
import urllib.parse
from dataclasses import dataclass, field

ICAP_PORT = 1344
ICAPS_PORT = 11344
CHUNK_SIZE = 64 * 1024
MAX_HEADER_BYTES = 64 * 1024
HEADER_END = b"\r\n\r\n"
STATUS_NO_CHANGE = 204
STATUS_OK = 200
HTTP_ERROR_FROM = 400
THREAT_HEADERS = ("x-infection-found", "x-virus-id", "x-violations-found", "x-virus-name", "x-blocked")
MODES = ("respmod", "reqmod")


class IcapError(Exception):
    """The ICAP server could not be reached or answered something unusable."""


@dataclass
class IcapResponse:
    status: int
    reason: str
    headers: dict = field(default_factory=dict)
    http_status: int = 0


@dataclass
class IcapTarget:
    host: str
    port: int
    service: str
    use_tls: bool

    @property
    def uri(self):
        scheme = "icaps" if self.use_tls else "icap"
        return "{0}://{1}:{2}{3}".format(scheme, self.host, self.port, self.service)


def parse_url(url):
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("icap", "icaps") or not parsed.hostname:
        raise IcapError("ICAP URL must look like icap://host:1344/service, got {0!r}".format(url))
    use_tls = parsed.scheme == "icaps"
    port = parsed.port or (ICAPS_PORT if use_tls else ICAP_PORT)
    service = parsed.path or "/"
    if parsed.query:
        service += "?" + parsed.query
    return IcapTarget(parsed.hostname, port, service, use_tls)


def _encapsulated_headers(mode, file_name, size):
    safe_name = urllib.parse.quote(os.path.basename(file_name) or "sample")
    if mode == "reqmod":
        request = ("PUT /{0} HTTP/1.1\r\nHost: multiav\r\nContent-Type: application/octet-stream\r\n"
                   "Content-Length: {1}\r\n\r\n").format(safe_name, size)
        return request, "req-hdr=0, req-body={0}".format(len(request))
    request = "GET /{0} HTTP/1.1\r\nHost: multiav\r\n\r\n".format(safe_name)
    response = ("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                "Content-Length: {0}\r\n\r\n").format(size)
    encapsulated = "req-hdr=0, res-hdr={0}, res-body={1}".format(len(request), len(request) + len(response))
    return request + response, encapsulated


def build_request_head(target, mode, file_name, size):
    """Return the ICAP header block plus encapsulated HTTP headers, ready to send before the body."""
    if mode not in MODES:
        raise IcapError("ICAP mode must be one of {0}".format(", ".join(MODES)))
    http_headers, encapsulated = _encapsulated_headers(mode, file_name, size)
    icap_head = ("{0} {1} ICAP/1.0\r\nHost: {2}\r\nUser-Agent: multiav-icap\r\nAllow: 204\r\n"
                 "Encapsulated: {3}\r\n\r\n").format(mode.upper(), target.uri, target.host, encapsulated)
    return (icap_head + http_headers).encode("latin-1")


def parse_response_head(raw):
    """Parse the ICAP status line and headers, plus the encapsulated HTTP status if present."""
    head, _separator, rest = raw.partition(HEADER_END)
    lines = head.decode("latin-1", "replace").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("ICAP/") or not parts[1].isdigit():
        raise IcapError("not an ICAP response: {0!r}".format(lines[0][:80]))

    headers = {}
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if separator:
            key = name.strip().lower()
            headers[key] = (headers[key] + "\n" + value.strip()) if key in headers else value.strip()

    http_status = 0
    http_line = rest.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if http_line.startswith("HTTP/"):
        status_text = http_line.split(" ", 2)[1] if " " in http_line else ""
        http_status = int(status_text) if status_text.isdigit() else 0
    return IcapResponse(int(parts[1]), parts[2] if len(parts) > 2 else "", headers, http_status)


def _threat_from_infection_found(value):
    # "Type=0; Resolution=2; Threat=Eicar-Test-Signature;"
    for part in value.split(";"):
        key, separator, threat = part.strip().partition("=")
        if separator and key.strip().lower() == "threat":
            return threat.strip()
    return value.strip()


def _threat_from_violations(value):
    # "1\n<file name>\n<threat name>\n<id>\n<disposition>" (header continuation lines)
    lines = [line.strip() for line in value.splitlines() if line.strip()]
    return lines[2] if len(lines) >= 3 else (lines[-1] if lines else "")


def threat_name(response):
    """Return the threat named by the server, "" when the file is clean."""
    headers = response.headers
    if "x-infection-found" in headers:
        return _threat_from_infection_found(headers["x-infection-found"]) or "infected"
    if "x-violations-found" in headers:
        return _threat_from_violations(headers["x-violations-found"]) or "infected"
    for header in ("x-virus-id", "x-virus-name", "x-blocked"):
        if headers.get(header):
            return headers[header]
    if response.status == STATUS_OK and response.http_status >= HTTP_ERROR_FROM:
        return "blocked by ICAP server (HTTP {0})".format(response.http_status)
    return ""


def _connect(target, timeout):
    try:
        sock = socket.create_connection((target.host, target.port), timeout=timeout)
    except OSError as err:
        raise IcapError("cannot connect to ICAP server {0}: {1}".format(target.uri, err)) from err
    if not target.use_tls:
        return sock
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context.wrap_socket(sock, server_hostname=target.host)


def _send_chunked(sock, handle):
    while True:
        chunk = handle.read(CHUNK_SIZE)
        if not chunk:
            break
        sock.sendall(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
    sock.sendall(b"0\r\n\r\n")


def head_is_complete(data):
    """True once the ICAP headers and, if announced, the encapsulated HTTP headers have arrived."""
    if HEADER_END not in data:
        return False
    icap_head = data.split(HEADER_END, 1)[0].lower()
    announces_http_headers = b"encapsulated:" in icap_head and (b"res-hdr" in icap_head or b"req-hdr" in icap_head)
    return not announces_http_headers or data.count(HEADER_END) >= 2


def _read_head(sock):
    data = b""
    while not head_is_complete(data) and len(data) < MAX_HEADER_BYTES:
        chunk = sock.recv(CHUNK_SIZE)
        if not chunk:
            break
        data += chunk
    if not data:
        raise IcapError("ICAP server closed the connection without answering")
    return data


def exchange(target, head, body_path, timeout):
    """Send ``head`` (and the file as chunked body, if given) and return the parsed response."""
    try:
        with _connect(target, timeout) as sock:
            sock.sendall(head)
            if body_path is not None:
                with open(body_path, "rb") as handle:
                    _send_chunked(sock, handle)
            return parse_response_head(_read_head(sock))
    except (OSError, ssl.SSLError) as err:
        raise IcapError("ICAP exchange with {0} failed: {1}".format(target.uri, err)) from err


def scan_file(target, mode, path, timeout):
    head = build_request_head(target, mode, path, os.path.getsize(path))
    return exchange(target, head, path, timeout)


def options(target, timeout):
    head = "OPTIONS {0} ICAP/1.0\r\nHost: {1}\r\nUser-Agent: multiav-icap\r\nEncapsulated: null-body=0\r\n\r\n"
    return exchange(target, head.format(target.uri, target.host).encode("latin-1"), None, timeout)
