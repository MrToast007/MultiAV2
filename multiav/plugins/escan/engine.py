"""eScan for Linux command-line scanner."""
from multiav_plugin.process import run
from multiav_plugin.results import Detection

NAME = "escan"
KIND = "av"
INFECTED_MARKER = "[INFECTED]"
VERSION_MARKER = "Version :"


def parse_scan_output(output):
    for line in output.splitlines():
        if INFECTED_MARKER in line:
            details = line.split(INFECTED_MARKER, 1)[1].strip(" :-[]")
            return Detection(True, details or "infected")
    return Detection(False)


def parse_version(output):
    for line in output.splitlines():
        if VERSION_MARKER in line:
            return line.split(VERSION_MARKER, 1)[1].strip()
    return output.strip().splitlines()[0] if output.strip() else "-"


def engine_version():
    return parse_version(run(["escan", "--version"], timeout=60).output)


def scan(path, timeout):
    # -ly: log only, -m-: do not move or disinfect
    completed = run(["escan", "-ly", "-m-", path], timeout=timeout, allowed_codes=(0, 1, 2, 3))
    return parse_scan_output(completed.output)


def update(timeout):
    run(["escan", "--update"], timeout=max(timeout, 900))
