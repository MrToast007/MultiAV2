"""IKARUS T3 command-line scanner for Linux (t3scan_l64)."""
import os
import re

from multiav_plugin.process import EngineError, run
from multiav_plugin.results import Detection

NAME = "ikarus"
KIND = "av"
IKARUS_DIR = os.environ.get("MULTIAV_IKARUS_DIR", "/opt/ikarus")
T3SCAN = os.path.join(IKARUS_DIR, "t3scan_l64")
T3UPDATE = os.path.join(IKARUS_DIR, "t3update_l64")
SIGNATURES = os.path.join(IKARUS_DIR, "t3sigs.vdb")
SIGNATURE_PATTERNS = (
    re.compile(r"Signature ['\"](.+?)['\"] found", re.IGNORECASE),
    re.compile(r"infected(?: with|:)\s*['\"]?([^'\"]+)['\"]?", re.IGNORECASE),
)
EXIT_CODES_WITH_VERDICT = (0, 1, 40)
VERSION_PATTERN = re.compile(r"(?:VDB|Signature)[^\n]*?(\d[\d.]+)", re.IGNORECASE)


def parse_scan_output(output):
    for line in output.splitlines():
        for pattern in SIGNATURE_PATTERNS:
            found = pattern.search(line)
            if found:
                return Detection(True, found.group(1).strip())
    return Detection(False)


def engine_version():
    output = run([T3SCAN, "-version"], timeout=60, allowed_codes=EXIT_CODES_WITH_VERDICT).output
    found = VERSION_PATTERN.search(output)
    return found.group(1) if found else (output.strip().splitlines() or ["-"])[0]


def prepare():
    if not os.path.isfile(SIGNATURES):
        raise EngineError("IKARUS signature file t3sigs.vdb is missing; run an update")
    os.chdir(IKARUS_DIR)


def scan(path, timeout):
    completed = run([T3SCAN, "-vdb", SIGNATURES, path], timeout=timeout, allowed_codes=EXIT_CODES_WITH_VERDICT)
    return parse_scan_output(completed.output)


def update(timeout):
    if not os.path.isfile(T3UPDATE):
        raise EngineError("t3update_l64 was not supplied; replace t3sigs.vdb and rebuild instead")
    run([T3UPDATE, "-vdbpath", IKARUS_DIR], timeout=max(timeout, 900))
