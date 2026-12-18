"""VirusTotal file report lookup (API v3). Needs VT_API_KEY in the environment."""
import datetime
import os

from multiav_plugin import http
from multiav_plugin.process import EngineError

NAME = "virustotal"
KIND = "lookup"
API_URL = "https://www.virustotal.com/api/v3/files/{0}"
GUI_URL = "https://www.virustotal.com/gui/file/{0}"
API_KEY_VARIABLE = "VT_API_KEY"
API_VERSION = "api-v3"
DETECTING_CATEGORIES = ("malicious", "suspicious")


def engine_version():
    return API_VERSION


def summarize(report):
    attributes = report.get("data", {}).get("attributes", {})
    analysis = attributes.get("last_analysis_results", {})
    detections = {engine: result.get("result") for engine, result in analysis.items()
                  if result.get("category") in DETECTING_CATEGORIES}
    stats = attributes.get("last_analysis_stats", {})
    analysed = attributes.get("last_analysis_date")
    sha256 = attributes.get("sha256", "")
    return {
        "found": True,
        "positives": stats.get("malicious", 0),
        "total": sum(stats.values()) if stats else 0,
        "scan_date": datetime.datetime.fromtimestamp(analysed, datetime.timezone.utc).isoformat() if analysed else "-",
        "detections": detections,
        "permalink": GUI_URL.format(sha256) if sha256 else "-",
    }


def lookup(hash_value, timeout):
    api_key = os.environ.get(API_KEY_VARIABLE, "").strip()
    if not api_key:
        raise EngineError("set API_KEY in the [VirusTotal] section of config.cfg")
    status, body = http.get(API_URL.format(hash_value), timeout, headers={"x-apikey": api_key})
    if status == http.HTTP_NOT_FOUND:
        return {"found": False}
    return summarize(http.parse_json(body, "VirusTotal"))
