"""Dr.Web for Linux 11.1: drweb-configd service plus drweb-ctl."""
import os
import time

from multiav_plugin.process import EngineError, run, start_daemon
from multiav_plugin.results import Detection

NAME = "drweb"
KIND = "av"
DRWEB_BIN = "/opt/drweb.com/bin"
DRWEB_CTL = os.path.join(DRWEB_BIN, "drweb-ctl")
CONFIGD = os.path.join(DRWEB_BIN, "drweb-configd")
DAEMON_START_TIMEOUT_SECONDS = 60
DAEMON_POLL_SECONDS = 1
INFECTED_MARKER = " - infected with "


def parse_scan_output(output):
    for line in output.splitlines():
        if INFECTED_MARKER in line:
            return Detection(True, line.split(INFECTED_MARKER, 1)[1].strip())
    return Detection(False)


def parse_baseinfo(output):
    details = {}
    for line in output.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            details[key.strip()] = value.strip()
    engine = details.get("Core engine", "-")
    records = details.get("Virus base records", "-")
    return "{0} records {1}".format(engine, records)


def _service_ready():
    try:
        run([DRWEB_CTL, "appinfo"], timeout=DAEMON_START_TIMEOUT_SECONDS)
    except EngineError:
        return False
    return True


def prepare():
    if _service_ready():
        return
    start_daemon([CONFIGD, "-d"])
    deadline = time.monotonic() + DAEMON_START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if _service_ready():
            return
        time.sleep(DAEMON_POLL_SECONDS)
    raise EngineError("drweb-configd did not start within {0}s".format(DAEMON_START_TIMEOUT_SECONDS))


def engine_version():
    prepare()
    return parse_baseinfo(run([DRWEB_CTL, "baseinfo"], timeout=60).output)


def scan(path, timeout):
    # the exit code alone is not trusted; the per-file verdict line is checked below
    completed = run([DRWEB_CTL, "scan", path], timeout=timeout, allowed_codes=(0, 1))
    if " - Ok" not in completed.output and INFECTED_MARKER not in completed.output:
        raise EngineError("unexpected drweb-ctl output: {0}".format(completed.output.strip()[-300:]))
    return parse_scan_output(completed.output)


def update(timeout):
    run([DRWEB_CTL, "update"], timeout=max(timeout, 900))
