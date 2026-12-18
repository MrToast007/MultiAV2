"""Running engine binaries with a timeout and readable failures."""
import os
import subprocess
import time
from dataclasses import dataclass

DEFAULT_TIMEOUT_SECONDS = 120
DAEMON_POLL_SECONDS = 0.5


class EngineError(Exception):
    """An engine binary failed in a way that leaves no usable verdict."""


@dataclass
class Completed:
    returncode: int
    output: str
    stdout: str = ""


def run(args, timeout=DEFAULT_TIMEOUT_SECONDS, allowed_codes=(0,)):
    """Run ``args`` (a list, never a shell string) and return its output.

    Raises EngineError when the binary is missing, times out or exits with a
    code outside ``allowed_codes``. Many scanners use non-zero codes to report
    a detection, so callers list the codes that still mean "scan finished".
    """
    try:
        completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError as err:
        raise EngineError("engine binary not found: {0}".format(args[0])) from err
    except subprocess.TimeoutExpired as err:
        raise EngineError("{0} timed out after {1}s".format(args[0], timeout)) from err

    output = (completed.stdout or "") + (completed.stderr or "")
    if completed.returncode not in allowed_codes:
        raise EngineError("{0} exited with code {1}: {2}".format(
            args[0], completed.returncode, output.strip()[-500:]))
    return Completed(completed.returncode, output, completed.stdout or "")


def wait_for_any_path(paths, timeout, poll_seconds=DAEMON_POLL_SECONDS):
    """Wait until one of ``paths`` exists (e.g. a daemon socket) and return it."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for path in paths:
            if os.path.exists(path):
                return path
        time.sleep(poll_seconds)
    raise EngineError("engine daemon did not come up within {0}s (waited for {1})".format(
        timeout, ", ".join(paths)))


def start_daemon(args):
    """Start a long-running engine daemon in the background."""
    try:
        return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError as err:
        raise EngineError("engine daemon not found: {0}".format(args[0])) from err
