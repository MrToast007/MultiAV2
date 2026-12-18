"""File metadata: libmagic, ssdeep, TrID and ExifTool."""
import json
import os
import re

from multiav_plugin.process import EngineError, run

NAME = "fileinfo"
KIND = "data"
TRID_DIR = os.environ.get("MULTIAV_TRID_DIR", "/opt/trid")
TRID_SCRIPT = os.path.join(TRID_DIR, "trid.py")
TRID_DEFS = os.path.join(TRID_DIR, "triddefs.trd")
TRID_RESULT_COUNT = "5"
TRID_LINE = re.compile(r"^\s*(\d+(?:\.\d+)?)%\s+(.*)$")
EXIFTOOL_SKIPPED_KEYS = ("SourceFile", "Directory", "FileName", "FilePermissions", "ExifToolVersion")


def engine_version():
    return "exiftool {0}".format(run(["exiftool", "-ver"], timeout=30).output.strip())


def parse_trid_output(output):
    matches = []
    for line in output.splitlines():
        found = TRID_LINE.match(line)
        if found:
            matches.append("{0}% {1}".format(found.group(1), found.group(2).strip()))
    return matches


def clean_exiftool(records):
    if not records:
        return {}
    return {key: value for key, value in records[0].items() if key not in EXIFTOOL_SKIPPED_KEYS}


def _magic(path, timeout):
    description = run(["file", "--brief", path], timeout=timeout).output.strip()
    mime = run(["file", "--brief", "--mime-type", path], timeout=timeout).output.strip()
    return {"type": description, "mime": mime}


def _ssdeep(path):
    import ppdeep
    return ppdeep.hash_from_file(path)


def _trid(path, timeout):
    if not os.path.isfile(TRID_SCRIPT):
        return ["TrID is not installed in this image"]
    output = run(["python3", TRID_SCRIPT, "-d", TRID_DEFS, "-n", TRID_RESULT_COUNT, path], timeout=timeout).output
    return parse_trid_output(output)


def _exiftool(path, timeout):
    output = run(["exiftool", "-json", "-n", path], timeout=timeout).output
    try:
        return clean_exiftool(json.loads(output))
    except ValueError as err:
        raise EngineError("exiftool returned unreadable output") from err


def scan(path, timeout):
    return {
        "magic": _magic(path, timeout),
        "ssdeep": _ssdeep(path),
        "trid": _trid(path, timeout),
        "exiftool": _exiftool(path, timeout),
    }


def update(timeout):
    if os.path.isfile(TRID_SCRIPT):
        run(["python3", TRID_SCRIPT, "-u", "-d", TRID_DEFS], timeout=max(timeout, 300))
