"""Avast Business Antivirus for Linux: the avast scan service plus the scan client."""
import os

from multiav_plugin.process import EngineError, run, wait_for_any_path
from multiav_plugin.results import Detection

NAME = "avast"
KIND = "av"
SOCKET_PATHS = ("/run/avast/scan.sock", "/var/run/avast/scan.sock")
DAEMON_START_TIMEOUT_SECONDS = 60
EXIT_CLEAN = 0
EXIT_INFECTED = 1
VPS_UPDATE = "/var/lib/avast/Setup/avast.vpsupdate"


def parse_scan_output(output):
    """Infected files are printed as "PATH<TAB>INFECTION", clean files print nothing."""
    for line in output.splitlines():
        if "\t" not in line:
            continue
        infection = line.split("\t", 1)[1].strip()
        if infection and infection not in ("[OK]", "[EXCLUDED]"):
            if infection == "[ERROR]":
                raise EngineError("avast could not scan the file")
            return Detection(True, infection)
    return Detection(False)


def prepare():
    if any(os.path.exists(socket_path) for socket_path in SOCKET_PATHS):
        return
    # the avast service forks into the background on start
    run(["avast"], timeout=DAEMON_START_TIMEOUT_SECONDS)
    wait_for_any_path(SOCKET_PATHS, DAEMON_START_TIMEOUT_SECONDS)


def engine_version():
    program = run(["scan", "-v"], timeout=30).output.strip()
    try:
        definitions = run(["scan", "-V"], timeout=30).output.strip()
    except EngineError:
        definitions = "-"
    return "{0} vps {1}".format(program, definitions)


def scan(path, timeout):
    completed = run(["scan", "-bfu", path], timeout=timeout, allowed_codes=(EXIT_CLEAN, EXIT_INFECTED))
    detection = parse_scan_output(completed.output)
    if completed.returncode == EXIT_INFECTED and not detection.infected:
        raise EngineError("avast reported an infection it did not name: {0}".format(completed.output.strip()))
    return detection


def update(timeout):
    run([VPS_UPDATE], timeout=max(timeout, 900))
