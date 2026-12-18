"""Small HTTP helper for hash lookup engines (standard library only)."""
import json
import urllib.error
import urllib.request

from multiav_plugin.process import EngineError

USER_AGENT = "multiav-plugin"
HTTP_NOT_FOUND = 404


def get(url, timeout, headers=None):
    """Return (status, body text). 404 is returned, other failures raise EngineError."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        if err.code == HTTP_NOT_FOUND:
            return err.code, ""
        raise EngineError("{0} answered HTTP {1}".format(request.host, err.code)) from err
    except (urllib.error.URLError, TimeoutError) as err:
        raise EngineError("could not reach {0}: {1}".format(request.host, err)) from err


def parse_json(text, source):
    try:
        return json.loads(text)
    except ValueError as err:
        raise EngineError("{0} returned invalid JSON".format(source)) from err
