#!/usr/bin/env python3
"""Start the MultiAV web server: python runserver.py [port]

web.py serves /static from the working directory, so the server always runs
from the multiav package directory. Use MULTIAV_CONFIG to point to a config
file elsewhere.
"""
import os
import sys

PACKAGE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))


def main():
    config_path = os.environ.get("MULTIAV_CONFIG")
    if config_path:
        os.environ["MULTIAV_CONFIG"] = os.path.abspath(config_path)

    os.chdir(PACKAGE_DIR)
    sys.path.insert(0, os.path.dirname(PACKAGE_DIR))

    from multiav.webapi import app
    app.run()


if __name__ == "__main__":
    main()
