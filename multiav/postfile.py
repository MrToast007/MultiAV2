import base64

import requests

DEFAULT_PORT = 8080
REQUEST_TIMEOUT_SECONDS = 600


def _base_url(host):
    if host.startswith("http://") or host.startswith("https://"):
        return host.rstrip("/")
    if ":" in host:
        return "http://" + host
    return "http://{0}:{1}".format(host, DEFAULT_PORT)


def post_multipart(host, fields, files):
    """
    Upload a sample to the MultiAV JSON API.
    fields is a sequence of (name, value) elements: [("minspeed", ..), ("allow_internet", ..)].
    files is a sequence of (name, filename, value) elements for data to be uploaded as files.
    Return the server's json response.
    """
    r = requests.post(_base_url(host) + '/api/v1/sample',
                      json={'allow_internet': fields[1][1],
                            'minspeed': int(fields[0][1]),
                            'sample': base64.b64encode(files[0][2]).decode("ascii"),
                            'sample_name': files[0][1]},
                      timeout=REQUEST_TIMEOUT_SECONDS)
    r.raise_for_status()
    return r.json()


def get_report(host, fields, files):
    r = requests.get(_base_url(host) + '/api/v1/sample/' + str(fields[0][1]), timeout=REQUEST_TIMEOUT_SECONDS)
    r.raise_for_status()
    return r.json()
