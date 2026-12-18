"""YARA with the YARA Forge rule set, compiled once and reused per scan."""
import io
import json
import os
import urllib.request
import zipfile

from multiav_plugin.process import EngineError

NAME = "yara"
KIND = "data"
RULES_DIR = os.environ.get("MULTIAV_YARA_RULES_DIR", "/opt/multiav/rules")
COMPILED_RULES = os.path.join(RULES_DIR, "rules.yarc")
RULES_VERSION_FILE = os.path.join(RULES_DIR, "VERSION")
RELEASE_API_URL = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
# core, extended or full; see https://github.com/YARAHQ/yara-forge
RULE_SET_ASSET = "yara-forge-rules-{0}.zip".format(os.environ.get("MULTIAV_YARA_RULE_SET", "core"))
DOWNLOAD_TIMEOUT_SECONDS = 300
MAX_STRINGS_PER_MATCH = 10


def _yara():
    try:
        import yara
    except ImportError as err:
        raise EngineError("yara-python is not installed") from err
    return yara


def engine_version():
    version = _yara().__version__
    try:
        with open(RULES_VERSION_FILE, encoding="utf-8") as handle:
            return "{0} rules {1}".format(version, handle.read().strip())
    except OSError:
        return version


def describe_match(match):
    strings = []
    for string_match in match.strings[:MAX_STRINGS_PER_MATCH]:
        strings.append(string_match.identifier)
    return {
        "rule": match.rule,
        "namespace": match.namespace,
        "tags": list(match.tags),
        "meta": dict(match.meta),
        "strings": strings,
    }


def scan(path, timeout):
    yara = _yara()
    try:
        rules = yara.load(COMPILED_RULES)
        matches = rules.match(path, timeout=timeout)
    except yara.Error as err:
        raise EngineError("yara scan failed: {0}".format(err)) from err
    return {"matches": [describe_match(match) for match in matches], "match_count": len(matches)}


def _extract_rule_text(archive_bytes):
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        names = [name for name in archive.namelist() if name.endswith(".yar")]
        if not names:
            raise EngineError("rule archive contains no .yar file")
        return "\n".join(archive.read(name).decode("utf-8", "replace") for name in names)


def _download_latest_rules():
    """Return (release tag, archive bytes) of the newest YARA Forge release."""
    try:
        with urllib.request.urlopen(RELEASE_API_URL, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            release = json.load(response)
        tag = release["tag_name"]
        assets = {asset["name"]: asset["browser_download_url"] for asset in release["assets"]}
        with urllib.request.urlopen(assets[RULE_SET_ASSET], timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            return tag, response.read()
    except (OSError, KeyError, ValueError) as err:
        raise EngineError("could not download YARA rules: {0}".format(err)) from err


def update(timeout):
    yara = _yara()
    release, archive_bytes = _download_latest_rules()

    try:
        rules = yara.compile(source=_extract_rule_text(archive_bytes))
    except yara.Error as err:
        raise EngineError("downloaded YARA rules do not compile: {0}".format(err)) from err

    os.makedirs(RULES_DIR, exist_ok=True)
    rules.save(COMPILED_RULES)
    with open(RULES_VERSION_FILE, "w", encoding="utf-8") as handle:
        handle.write(release)
