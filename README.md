```
Don't forget to ⭐ this repo if you like MultiAV2!
```

MultiAV2:
=======================
Combine the awesome approaches of blacktop's av docker plugins with joxeankoret's MultiAV! Pure simplicity and pythonness! Autoscale support for huge scan tasks using docker-machine included!

**Quicklinks:**
- [QuickStart Guide](https://github.com/sakkiii/MultiAV2/wiki/QuickStart-Guide)
- [Configuration Documentation](https://github.com/sakkiii/MultiAV2/wiki/Configuration)
- [REST API Documentation](https://github.com/sakkiii/MultiAV2/wiki/REST-API)
- [MultiAV2 in Action](https://github.com/sakkiii/MultiAV2/wiki/MultiAV2-in-Action)

## Quick start

Requirements: Linux host, Python 3.10+, Docker (current user in the `docker` group) and PostgreSQL.

```bash
git clone https://github.com/MrToast007/MultiAV2 && cd MultiAV2
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

# local PostgreSQL matching the defaults in multiav/config.cfg
docker compose up -d db

# pulls the plugin images on first start, then serves http://localhost:8080
python multiav/scripts/runserver.py 8080
```

Configuration lives in `multiav/config.cfg` (or point `MULTIAV_CONFIG` to your own file).
Every option can be overridden with an environment variable, which is the recommended way to pass secrets:

| Option | Environment variable |
| --- | --- |
| `[MULTIAV] DATABASE_PASSWORD` | `MULTIAV_DATABASE_PASSWORD` |
| `[MULTIAV] DATABASE_HOST` / `DATABASE_PORT` | `MULTIAV_DATABASE_HOST` / `MULTIAV_DATABASE_PORT` |
| `[VirusTotal] API_KEY` | `MULTIAV_VIRUSTOTAL_API_KEY` |
| `[BitDefender] LICENSE_KEY` | `MULTIAV_BITDEFENDER_LICENSE_KEY` |

REST API: `POST /api/v1/sample` (JSON: `sample` base64, `sample_name`, `minspeed`, `allow_internet`),
`GET /api/v1/sample/<report id>`, `GET /api/v1/sample` and `GET /api/v1/scanner`.

### Development

```bash
pip install -e ".[dev]"
ruff check .
pytest
```

### Known limitations

* The [malice plugin images](https://hub.docker.com/u/malice) were last published in 2019 and are no longer maintained.
  Several vendor update servers behind them are offline, so "Update plugins" can fail for some engines.
* The auto-scale strategy relies on `docker-machine`, which Docker archived in 2021. It still works with
  [GitLab's maintained fork](https://gitlab.com/gitlab-org/ci-cd/docker-machine), but needs a driver for your provider.

## Key Features

* **Quick installation** - No AV installation required, everything is handled by MultiAV2 and is powered by docker containers
* **Easy integration** - Access via web interface, REST API or python client
* **Secure by design** - All engines operate in isolated docker containers preventing access the samples to gain access to the infrastructure
* **Stay in control of your samples** - No leaks to AV vendors by design
* **Reproducible, reliable results** - Reports specially designed to contain all information required to reproduce scan results
* **Effortless updating** - One click AV engine update, guarantee that the shown av versions are used for scans (no unnoticed updates possible by design)
* **Multiple scanning strategies** - define how your scans are executed / scheduled. Locally, Locally with a global limit or using the powerfull **auto scaleing system** supporting 17 hypervisors and cloud computing services
* **Scan samples with 14 AV plugins**:
  * Avast[**Requires License**] - Repo: [here](https://github.com/malice-plugins/avast)
  * Avg [*Update Not Working*] - Repo: [here](https://github.com/malice-plugins/avg)
  * Avira[**Requires License**] - Repo: [here](https://github.com/malice-plugins/avira)
  * BitDefender[**Requires License**] - Repo: [here](https://github.com/malice-plugins/bitdefender)
  * Comodo - Repo: [here](https://github.com/malice-plugins/comodo)
  * ClamAV - Repo: [here](https://github.com/malice-plugins/clamav)
  * DrWeb - Repo: [here](https://github.com/malice-plugins/drweb)
  * FProt - Repo: [here](https://github.com/malice-plugins/fprot)
  * EScan - Repo: [here](https://github.com/malice-plugins/escan)
  * FSecure - Repo: [here](https://github.com/malice-plugins/fsecure)
  * Kaspersky[**Requires License**] - Repo: [here](https://github.com/malice-plugins/kaspersky)
  * McAfee - Repo: [here](https://github.com/malice-plugins/mcafee)
  * Sophos - Repo: [here](https://github.com/malice-plugins/sophos)
  * Windows Defender - Repo: [here](https://github.com/malice-plugins/windows-defender)
* **Gain additional information using 7 Intel, File format or Metadata plugins**:
  * FileInfo (exiftool, TRiD and ssdeep) - Repo: [here](https://github.com/malice-plugins/fileinfo)
  * Floss - Repo: [here](https://github.com/malice-plugins/floss)
  * NationalSoftwareReferenceLibrary - Repo: [here](https://github.com/malice-plugins/nsrl)
  * PEScan - Repo: [here](https://github.com/malice-plugins/pescan)
  * VirusTotal[**Requires API Key**] - Repo: [here](https://github.com/malice-plugins/virustotal)
  * Yara - Repo: [here](https://github.com/malice-plugins/yara)
  
## Contributors
Thanx to @jampe @joxeankoret @blacktop
