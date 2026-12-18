"""The ``avscan`` command every MultiAV scanner image exposes.

Usage (the working directory is /malware):
    avscan [--timeout N] [scan] FILE    scan a file, print JSON
    avscan [--timeout N] lookup HASH     look up a hash (lookup engines)
    avscan update                        refresh signatures, record the date
    avscan web                           idle so MultiAV can ``docker exec`` scans
    avscan --version                     "<name> version v<x>, BuildTime: <date>"

Engines are plain modules named ``engine`` with NAME, KIND ("av", "data" or
"lookup"), engine_version(), and scan() or lookup(). They may add prepare()
to start a daemon and update() to refresh signatures.
"""
import importlib
import json
import os
import sys
import time

from multiav_plugin import results
from multiav_plugin.process import DEFAULT_TIMEOUT_SECONDS, EngineError

COMMANDS = ("scan", "lookup", "update", "web")
IDLE_SLEEP_SECONDS = 3600
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2


class UsageError(Exception):
    pass


def parse_args(argv):
    """Return (command, target, timeout). Raises UsageError on bad input."""
    timeout = DEFAULT_TIMEOUT_SECONDS
    rest = []
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--timeout":
            if not args:
                raise UsageError("--timeout needs a value")
            timeout = _parse_timeout(args.pop(0))
        elif arg.startswith("--timeout="):
            timeout = _parse_timeout(arg.split("=", 1)[1])
        else:
            rest.append(arg)

    if rest == ["--version"]:
        return "version", None, timeout
    if not rest:
        raise UsageError("nothing to do; pass a file, lookup HASH, update, web or --version")

    command = rest[0] if rest[0] in COMMANDS else "scan"
    targets = rest[1:] if rest[0] in COMMANDS else rest
    if command in ("scan", "lookup") and len(targets) != 1:
        raise UsageError("{0} needs exactly one argument".format(command))
    return command, (targets[0] if targets else None), timeout


def _parse_timeout(value):
    try:
        timeout = int(value)
    except ValueError as err:
        raise UsageError("--timeout must be a whole number of seconds") from err
    if timeout <= 0:
        raise UsageError("--timeout must be positive")
    return timeout


def version_line(engine):
    try:
        version = engine.engine_version()
    except EngineError:
        version = results.UNKNOWN
    # MultiAV reads the version up to the first comma
    version = str(version).replace(",", " ").strip().lstrip("vV") or results.UNKNOWN
    return "{0} version v{1}, BuildTime: {2}".format(engine.NAME, version, results.read_buildtime())


def _prepare(engine):
    prepare = getattr(engine, "prepare", None)
    if prepare is not None:
        prepare()


def scan_report(engine, path, timeout):
    # resolve before prepare(), which may change the working directory
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise EngineError("file not found: {0}".format(path))
    _prepare(engine)
    outcome = engine.scan(path, timeout)
    if engine.KIND != "av":
        return outcome
    return results.av_report(engine.NAME, outcome, engine.engine_version(), results.read_updated())


def lookup_report(engine, hash_value, timeout):
    if not results.is_valid_hash(hash_value):
        raise EngineError("not an md5, sha1 or sha256 hash: {0}".format(hash_value))
    if engine.KIND != "lookup":
        raise EngineError("{0} does not support hash lookups".format(engine.NAME))
    _prepare(engine)
    return {engine.NAME: engine.lookup(hash_value.lower(), timeout)}


def error_report(engine, message):
    if engine.KIND == "av":
        return results.av_error(engine.NAME, message, results.read_updated())
    if engine.KIND == "lookup":
        # MultiAV unwraps single-key lookup answers, so the error must sit inside the engine key
        return {engine.NAME: {"error": message}}
    return {"error": message}


def run_update(engine, timeout):
    _prepare(engine)
    update = getattr(engine, "update", None)
    if update is not None:
        update(timeout)
    results.write_updated()


def _emit(payload):
    print(json.dumps(payload, default=str))


def _run_command(engine, command, target, timeout):
    if command == "version":
        print(version_line(engine))
    elif command == "web":
        _prepare(engine)
        while True:
            time.sleep(IDLE_SLEEP_SECONDS)
    elif command == "update":
        run_update(engine, timeout)
        print("{0} updated: {1}".format(engine.NAME, results.read_updated()))
    elif command == "lookup":
        _emit(lookup_report(engine, target, timeout))
    else:
        _emit(scan_report(engine, target, timeout))
    return EXIT_OK


def main(argv, engine=None):
    engine = engine or importlib.import_module("engine")
    try:
        command, target, timeout = parse_args(argv)
    except UsageError as err:
        print("usage error: {0}".format(err), file=sys.stderr)
        return EXIT_USAGE

    try:
        return _run_command(engine, command, target, timeout)
    except EngineError as err:
        if command == "update":
            print("update failed: {0}".format(err), file=sys.stderr)
            return EXIT_FAILED
        # scans always answer with JSON so MultiAV can show the error per engine
        _emit(error_report(engine, str(err)))
        return EXIT_OK
