"""Obfuscated string extraction with Mandiant FLOSS."""
import json
import os

from multiav_plugin.process import EngineError, run

NAME = "floss"
KIND = "data"
FLOSS_BINARY = os.environ.get("MULTIAV_FLOSS_BINARY", "/usr/local/bin/floss")
MAX_STRINGS_PER_KIND = 200
STRING_KINDS = ("decoded_strings", "stack_strings", "tight_strings", "static_strings")


def engine_version():
    return run([FLOSS_BINARY, "--version"], timeout=60).output.strip().split()[-1]


def summarize(report):
    strings = report.get("strings", {})
    summary = {}
    for kind in STRING_KINDS:
        values = [entry.get("string", "") if isinstance(entry, dict) else str(entry)
                  for entry in strings.get(kind, [])]
        summary[kind] = {"count": len(values), "strings": values[:MAX_STRINGS_PER_KIND]}
    return summary


def scan(path, timeout):
    # FLOSS exits non-zero for files it cannot analyse (e.g. non-PE files); it then prints no JSON
    completed = run([FLOSS_BINARY, "--quiet", "--json", path], timeout=timeout, allowed_codes=(0, 1))
    try:
        return summarize(json.loads(completed.stdout))
    except ValueError as err:
        raise EngineError("floss produced no report: {0}".format(completed.output.strip()[-300:])) from err
