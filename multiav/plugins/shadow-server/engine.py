"""Shadowserver Bin Check: is this a known-good file from a software vendor?"""
from multiav_plugin import http

NAME = "shadow_server"
KIND = "lookup"
API_URL = "https://bin-test.shadowserver.org/api?{0}={1}"
HASH_PARAMETER_BY_LENGTH = {32: "md5", 40: "sha1", 64: "sha256"}
SERVICE_VERSION = "bin-test"


def engine_version():
    return SERVICE_VERSION


def parse_response(text):
    """The service answers "<hash>" when unknown and "<hash> {json}" when known."""
    _hash, _separator, details = text.strip().partition(" ")
    if not details:
        return {"found": False}
    record = http.parse_json(details, "Shadowserver")
    return {"found": True, "known_good": record}


def lookup(hash_value, timeout):
    parameter = HASH_PARAMETER_BY_LENGTH[len(hash_value)]
    _status, body = http.get(API_URL.format(parameter, hash_value), timeout)
    return parse_response(body)
