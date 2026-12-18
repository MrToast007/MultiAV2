"""ClamAV via clamscan, signatures from freshclam."""
from multiav_plugin.process import EngineError, run
from multiav_plugin.results import Detection

NAME = "clamav"
KIND = "av"
EXIT_CLEAN = 0
EXIT_FOUND = 1
FOUND_SUFFIX = " FOUND"


def parse_scan_output(output):
    for line in output.splitlines():
        line = line.strip()
        if line.endswith(FOUND_SUFFIX) and ": " in line:
            signature = line.rsplit(": ", 1)[1][:-len(FOUND_SUFFIX)]
            return Detection(True, signature.strip())
    return Detection(False)


def parse_version(output):
    # "ClamAV 1.4.3/27850/Wed Dec 17 09:25:02 2026" -> "1.4.3/27850"
    text = output.strip()
    if text.startswith("ClamAV "):
        text = text[len("ClamAV "):]
    parts = text.split("/")
    return "/".join(parts[:2]) if parts and parts[0] else "-"


def engine_version():
    return parse_version(run(["clamscan", "--version"], timeout=30).output)


def scan(path, timeout):
    completed = run(["clamscan", "--no-summary", "--stdout", path], timeout=timeout,
                    allowed_codes=(EXIT_CLEAN, EXIT_FOUND))
    detection = parse_scan_output(completed.output)
    if completed.returncode == EXIT_FOUND and not detection.infected:
        raise EngineError("clamscan reported a detection it did not name: {0}".format(completed.output.strip()))
    return detection


def update(timeout):
    run(["freshclam", "--stdout"], timeout=max(timeout, 600))
