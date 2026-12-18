.. :changelog:

History
-------

0.3.0 (2026-12-18)
~~~~~~~~~~~~~~~~~~

* Scanner images are now built from ``multiav/plugins`` (Debian trixie, Python 3.13) and tagged
  ``multiav/<engine>`` instead of pulling the unmaintained 2019 ``malice/*`` images.
* One shared ``avscan`` runtime per image; "Update plugins" rebuilds without cache and refreshes signatures.
* Free engines: ClamAV, YARA (YARA Forge rules), FileInfo, PEScan, FLOSS 3.2, Windows Defender (loadlibrary x64),
  Shadowserver, VirusTotal API v3 and NSRL RDSv3 (mounted database).
* Licensed engines build from vendor files you supply: Avast, Dr.Web, McAfee/Trellix, plus experimental
  Kaspersky, IKARUS and eScan.
* Removed discontinued engines: AVG, Avira, BitDefender, Comodo, F-Prot, F-Secure and Sophos.
* VirusTotal's key is passed as an environment variable instead of a command-line flag.
* New "Scanner images" workflow builds and EICAR-tests every free image.
* ICAP engine: any antivirus server that speaks ICAP (ESET, Bitdefender Security Server, WithSecure Atlant,
  Sophos SAVDI, Kaspersky Scan Engine, ...) can be added with an ``[ICAP:<Name>]`` config section.
* Environment overrides for sections with punctuation use "_" (``[ICAP:ESET] URL`` -> ``MULTIAV_ICAP_ESET_URL``).

0.2.0 (2026-12-18)
~~~~~~~~~~~~~~~~~~

* Python 3.10 - 3.13 support: replace the removed ``SafeConfigParser`` and move to web.py 0.76
  (0.62 cannot be installed on Python 3.13).
* Packaging moved to ``pyproject.toml``; GitHub Actions run ruff and pytest on 3.10 - 3.13;
  CodeQL v3 and Dependabot. Travis, tox and setup.py removed.
* Config options can be overridden with ``MULTIAV_*`` environment variables.
* Fixes: docker commands are tokenized with shlex and checked by exit code (BuildKit builds,
  quoted ``--format`` arguments); busy-looping worker threads; scan event handlers of concurrent
  uploads overwriting each other; missing ``/api/v1/scanner`` handler; broken non-JS upload form;
  update results reported as successful on error; stale update status on re-run; CSV export page
  offset; pagination page count; agent upload sending bytes as JSON; auto-scale crashes when the
  machine limit is reached and on machine startup failures; one database connection and schema
  check per request.
