"""Result shapes MultiAV reads back from a scanner image."""
import datetime
import os
import re
from dataclasses import dataclass

STATE_DIR = os.environ.get("MULTIAV_STATE_DIR", "/opt/multiav")
UPDATED_FILE_NAME = "UPDATED"
BUILDTIME_FILE_NAME = "BUILDTIME"
UNKNOWN = "-"
DATE_STAMP_FORMAT = "%Y%m%d"
HASH_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")


@dataclass
class Detection:
    infected: bool
    result: str = ""


def _read_state(file_name, state_dir):
    state_dir = state_dir or STATE_DIR
    try:
        with open(os.path.join(state_dir, file_name), encoding="utf-8") as handle:
            return handle.read().strip() or UNKNOWN
    except OSError:
        return UNKNOWN


def read_updated(state_dir=None):
    return _read_state(UPDATED_FILE_NAME, state_dir)


def read_buildtime(state_dir=None):
    return _read_state(BUILDTIME_FILE_NAME, state_dir)


def write_updated(state_dir=None, today=None):
    state_dir = state_dir or STATE_DIR
    today = today or datetime.datetime.now(datetime.timezone.utc)
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, UPDATED_FILE_NAME), "w", encoding="utf-8") as handle:
        handle.write(today.strftime(DATE_STAMP_FORMAT))


def av_report(name, detection, engine_version, updated):
    return {name: {
        "infected": detection.infected,
        "result": detection.result,
        "engine": engine_version,
        "updated": updated,
        "error": "",
    }}


def av_error(name, message, updated):
    return {name: {
        "infected": False,
        "result": "",
        "engine": UNKNOWN,
        "updated": updated,
        "error": message,
    }}


def is_valid_hash(value):
    return bool(HASH_PATTERN.match(value or ""))
