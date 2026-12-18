"""Kaspersky Endpoint Security for Linux (KESL 12) via kesl-control. Experimental."""
import os
import re
import time

from multiav_plugin.process import EngineError, run, start_daemon
from multiav_plugin.results import Detection

NAME = "kaspersky"
KIND = "av"
KESL_CONTROL = "/opt/kaspersky/kesl/bin/kesl-control"
KESL_DAEMON = os.environ.get("MULTIAV_KESL_DAEMON", "/opt/kaspersky/kesl/libexec/kesl")
DAEMON_START_TIMEOUT_SECONDS = 120
DAEMON_POLL_SECONDS = 2
THREAT_PATTERNS = (
    re.compile(r"(?:Threat name|DetectName|Detected object name)\s*[:=]\s*(.+)", re.IGNORECASE),
    re.compile(r"detected\s+['\"]?([\w.:/-]+)", re.IGNORECASE),
)
NO_THREATS_PATTERN = re.compile(r"Threats found\s*[:=]?\s*0\b", re.IGNORECASE)
UPDATE_TASK_ID = "6"


def parse_scan_output(output):
    if NO_THREATS_PATTERN.search(output):
        return Detection(False)
    for line in output.splitlines():
        for pattern in THREAT_PATTERNS:
            found = pattern.search(line)
            if found:
                return Detection(True, found.group(1).strip())
    return Detection(False)


def _app_info():
    return run([KESL_CONTROL, "--app-info"], timeout=60).output


def prepare():
    try:
        _app_info()
        return
    except EngineError:
        start_daemon([KESL_DAEMON])
    deadline = time.monotonic() + DAEMON_START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            _app_info()
            return
        except EngineError:
            time.sleep(DAEMON_POLL_SECONDS)
    raise EngineError("KESL did not start within {0}s".format(DAEMON_START_TIMEOUT_SECONDS))


def engine_version():
    for line in _app_info().splitlines():
        if line.strip().lower().startswith("version"):
            return line.split(":", 1)[-1].strip()
    return "-"


def scan(path, timeout):
    completed = run([KESL_CONTROL, "--scan-file", path, "--action", "Skip"], timeout=timeout,
                    allowed_codes=(0, 1))
    return parse_scan_output(completed.output)


def update(timeout):
    run([KESL_CONTROL, "--start-task", UPDATE_TASK_ID, "-W"], timeout=max(timeout, 1800))
