"""Any antivirus server that speaks ICAP, configured per [ICAP:<Name>] section in MultiAV.

The container gets ICAP_URL (icap:// or icaps://), ICAP_MODE (respmod or reqmod)
and ICAP_NAME from MultiAV. The server updates its own signatures, so there is
no update step here; the server's ISTag (which changes with each signature
update) is reported as the engine version.
"""
import os

import icap_client
from multiav_plugin.process import EngineError
from multiav_plugin.results import Detection

NAME = os.environ.get("ICAP_NAME", "icap")
KIND = "av"
OPTIONS_TIMEOUT_SECONDS = 30
ACCEPTED_STATUSES = (icap_client.STATUS_OK, icap_client.STATUS_NO_CHANGE)


def _target():
    url = os.environ.get("ICAP_URL", "").strip()
    if not url:
        raise EngineError("set URL in the [ICAP:{0}] section of config.cfg".format(NAME))
    try:
        return icap_client.parse_url(url)
    except icap_client.IcapError as err:
        raise EngineError(str(err)) from err


def _mode():
    return os.environ.get("ICAP_MODE", "respmod").strip().lower() or "respmod"


def describe_service(response):
    service = response.headers.get("service", "").strip('"')
    istag = response.headers.get("istag", "").strip('"')
    return " ".join(part for part in (service, istag) if part) or "-"


def engine_version():
    # informational only: a failed OPTIONS request must not turn a finished scan into an error
    try:
        return describe_service(icap_client.options(_target(), OPTIONS_TIMEOUT_SECONDS))
    except (icap_client.IcapError, EngineError):
        return "-"


def verdict(response):
    if response.status not in ACCEPTED_STATUSES:
        raise EngineError("ICAP server answered {0} {1}".format(response.status, response.reason))
    threat = icap_client.threat_name(response)
    return Detection(True, threat) if threat else Detection(False)


def scan(path, timeout):
    try:
        response = icap_client.scan_file(_target(), _mode(), path, timeout)
    except icap_client.IcapError as err:
        raise EngineError(str(err)) from err
    return verdict(response)
