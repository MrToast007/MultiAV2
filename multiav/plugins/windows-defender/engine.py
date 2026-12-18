"""Microsoft Defender's engine (mpengine.dll) run on Linux through taviso/loadlibrary."""
import os
import re
import tempfile

from multiav_plugin.process import EngineError, run
from multiav_plugin.results import Detection

NAME = "windows_defender"
KIND = "av"
LOADLIBRARY_DIR = os.environ.get("MULTIAV_LOADLIBRARY_DIR", "/opt/loadlibrary")
MPCLIENT = os.path.join(LOADLIBRARY_DIR, "build", "x64", "mpclient_x64")
ENGINE_DIR = os.path.join(LOADLIBRARY_DIR, "engine", "x64")
ENGINE_DLL = os.path.join(ENGINE_DIR, "mpengine.dll")
DEFINITIONS_URL = "https://go.microsoft.com/fwlink/?LinkID=121721&arch=x64"
THREAT_PATTERN = re.compile(r"Threat (.+?) identified")
DOWNLOAD_TIMEOUT_SECONDS = 900


def parse_scan_output(output):
    found = THREAT_PATTERN.search(output)
    if found:
        return Detection(True, found.group(1).strip())
    return Detection(False)


def engine_version():
    output = run(["exiftool", "-s3", "-ProductVersionNumber", ENGINE_DLL], timeout=30).output.strip()
    return output or "-"


def scan(path, timeout):
    # mpclient resolves the engine relative to the loadlibrary checkout
    completed = run([MPCLIENT, path], timeout=timeout, allowed_codes=(0, 1))
    if "Scanning input" not in completed.output and not THREAT_PATTERN.search(completed.output):
        raise EngineError("mpclient did not scan the file: {0}".format(completed.output.strip()[-300:]))
    return parse_scan_output(completed.output)


def prepare():
    os.chdir(LOADLIBRARY_DIR)


def update(timeout):
    with tempfile.TemporaryDirectory() as work_dir:
        package = os.path.join(work_dir, "mpam-fe.exe")
        run(["curl", "-fsSL", "-o", package, DEFINITIONS_URL], timeout=DOWNLOAD_TIMEOUT_SECONDS)
        run(["cabextract", "-q", "-d", ENGINE_DIR, package], timeout=DOWNLOAD_TIMEOUT_SECONDS)
