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

# builds the enabled scanner images on first start (several minutes), then serves http://localhost:8080
python multiav/scripts/runserver.py 8080
```

Configuration lives in `multiav/config.cfg` (or point `MULTIAV_CONFIG` to your own file).
Every option can be overridden with an environment variable, which is the recommended way to pass secrets:

| Option | Environment variable |
| --- | --- |
| `[MULTIAV] DATABASE_PASSWORD` | `MULTIAV_DATABASE_PASSWORD` |
| `[MULTIAV] DATABASE_HOST` / `DATABASE_PORT` | `MULTIAV_DATABASE_HOST` / `MULTIAV_DATABASE_PORT` |
| `[VirusTotal] API_KEY` | `MULTIAV_VIRUSTOTAL_API_KEY` |
| `[NSRL] DATABASE_PATH` | `MULTIAV_NSRL_DATABASE_PATH` |
| `[MULTIAV] PLUGIN_BUILD_CONTEXT` | `MULTIAV_PLUGIN_BUILD_CONTEXT` |

REST API: `POST /api/v1/sample` (JSON: `sample` base64, `sample_name`, `minspeed`, `allow_internet`),
`GET /api/v1/sample/<report id>`, `GET /api/v1/sample` and `GET /api/v1/scanner`.

### Scanner images

Every engine runs in its own image, built from `multiav/plugins/<engine>/Dockerfile` on current
Debian (python:3.13-slim-trixie) and tagged `multiav/<engine>`. MultiAV builds them itself; to build one by hand:

```bash
cd multiav/plugins
docker build -t multiav/clamav:latest -f clamav/Dockerfile .
```

Each image answers the same small protocol through its `avscan` command (`avscan FILE`, `avscan lookup HASH`,
`avscan update`, `avscan --version`), implemented once in `multiav/plugins/common`. "Update plugins" in the
web UI rebuilds the image and runs `avscan update`, so signatures and engines are always current.

Licensed engines need files only the vendor can give you. Put them in `multiav/plugins/<engine>/vendor/`
(each folder has a README listing what to add), then set `DISABLED=False` for that engine. Those folders
are git-ignored and only visible to their own image build, so keys are never committed or shared between images.

ICAP servers need no vendor files: add a `[ICAP:<Name>]` section with the server's `URL` (see the example at
the end of `config.cfg`). Each section becomes its own engine and image (`multiav/icap-<name>`); the antivirus
runs and updates itself on that server, and its ISTag is shown as the engine version.

The `Scanner images` GitHub workflow builds every free image and scans the EICAR test file with it.

### Development

```bash
pip install -e ".[dev]"
ruff check .
pytest
```

### Known limitations

* Licensed engines (Avast, Dr.Web, McAfee/Trellix, Kaspersky, IKARUS, eScan) are written against the vendors'
  documented command-line tools but could not be tested without licenses. Kaspersky, IKARUS and eScan are
  experimental; please report what their output looks like if parsing is off.
* Engines removed because the product is discontinued or only installs through a cloud console:
  AVG, Avira, BitDefender (bdscan), Comodo, F-Prot, F-Secure (fsav) and Sophos (SAV for Linux).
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
* **Scan samples with 8 AV engines** (images in `multiav/plugins`):
  * ClamAV - free
  * Windows Defender (Microsoft's engine via [loadlibrary](https://github.com/taviso/loadlibrary)) - free, disabled by default
  * Avast Business Antivirus for Linux [**Requires License**]
  * Dr.Web for Linux [**Requires Key**, 30-day demo available]
  * McAfee / Trellix Command Line Scanner [**Requires Installer**]
  * Kaspersky Endpoint Security for Linux [**Requires License**, experimental, not for US customers]
  * IKARUS T3 [**Requires Files from IKARUS**, experimental]
  * eScan for Linux [**Requires Installer**, experimental]
  * Any antivirus server that speaks ICAP (ESET File Security, Bitdefender Security Server, WithSecure Atlant,
    Sophos SAVDI, Kaspersky Scan Engine, Skyhigh Web Gateway, c-icap + ClamAV) - one `[ICAP:<Name>]` section per server
* **Gain additional information using 7 Intel, File format or Metadata plugins**:
  * FileInfo (libmagic, ssdeep, TrID and ExifTool)
  * FLOSS (Mandiant)
  * PEScan (pefile)
  * YARA (with the [YARA Forge](https://github.com/YARAHQ/yara-forge) rule set)
  * Shadowserver Bin Check (known-good lookup)
  * VirusTotal [**Requires API Key**]
  * NSRL [**Requires the RDSv3 database**]

## Contributors
Thanx to @jampe @joxeankoret @blacktop. The scanner images are ported from blacktop's archived
[malice plugins](https://github.com/malice-plugins).
