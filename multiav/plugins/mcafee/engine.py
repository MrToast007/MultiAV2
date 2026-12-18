"""Trellix (McAfee) Command Line Scanner, DATs from the public common updater."""
import configparser
import hashlib
import io
import os
import re
import urllib.request
import zipfile

from multiav_plugin.process import EngineError, run
from multiav_plugin.results import Detection

NAME = "mcafee"
KIND = "av"
UVSCAN_DIR = os.environ.get("MULTIAV_UVSCAN_DIR", "/usr/local/uvscan")
UVSCAN = os.path.join(UVSCAN_DIR, "uvscan")
UPDATE_SITE = os.environ.get("MULTIAV_MCAFEE_UPDATE_SITE", "https://update.nai.com/products/commonupdater")
DAT_FILES = ("avvscan.dat", "avvnames.dat", "avvclean.dat")
EXIT_CLEAN = 0
EXIT_FOUND = 13
DOWNLOAD_TIMEOUT_SECONDS = 900
FOUND_PATTERN = re.compile(r"Found:?\s+(?:the\s+)?(.+)$", re.IGNORECASE)
TRAILING_KINDS = (" virus", " trojan", " potentially unwanted program", " application")


def clean_detection_name(text):
    """"the W32/Generic trojan !!!" -> "W32/Generic"; "EICAR test file NOT a virus." stays whole."""
    name = text.strip().rstrip("!. ").strip()
    if " not a " in name.lower():
        return name
    for kind in TRAILING_KINDS:
        if name.lower().endswith(kind):
            return name[:-len(kind)].strip()
    return name


def parse_scan_output(output):
    for line in output.splitlines():
        found = FOUND_PATTERN.search(line.strip())
        if found:
            return Detection(True, clean_detection_name(found.group(1)))
    return Detection(False)


def parse_version(output):
    details = {}
    for line in output.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            details[key.strip().lower()] = value.strip()
    engine = details.get("av engine version", details.get("engine version", "-"))
    dat = details.get("dat set version", details.get("dat version", "-"))
    return "{0} dat {1}".format(engine.split()[0] if engine else "-", dat.split()[0] if dat else "-")


def engine_version():
    return parse_version(run([UVSCAN, "--version"], timeout=60).output)


def scan(path, timeout):
    completed = run([UVSCAN, "--secure", "--summary", path], timeout=timeout,
                    allowed_codes=(EXIT_CLEAN, EXIT_FOUND))
    detection = parse_scan_output(completed.output)
    if completed.returncode == EXIT_FOUND and not detection.infected:
        return Detection(True, "unnamed detection")
    return detection


def read_dat_index(text):
    index = configparser.ConfigParser()
    index.read_string(text)
    section = index["AVV-ZIP"]
    return section["FilePath"], section["FileName"], section["MD5"].lower()


def _download(url):
    try:
        with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            return response.read()
    except OSError as err:
        raise EngineError("could not download {0}: {1}".format(url, err)) from err


def update(timeout):
    index_text = _download(UPDATE_SITE + "/avvdat.ini").decode("utf-8", "replace")
    try:
        file_path, file_name, expected_md5 = read_dat_index(index_text)
    except (KeyError, configparser.Error) as err:
        raise EngineError("unexpected avvdat.ini format") from err

    archive = _download(UPDATE_SITE + file_path + file_name)
    # the vendor publishes only an MD5; it guards against truncated downloads, not tampering (HTTPS does that)
    if hashlib.md5(archive, usedforsecurity=False).hexdigest() != expected_md5:
        raise EngineError("DAT archive {0} failed its MD5 check".format(file_name))
    with zipfile.ZipFile(io.BytesIO(archive)) as dat_zip:
        for dat_file in DAT_FILES:
            dat_zip.extract(dat_file, UVSCAN_DIR)
