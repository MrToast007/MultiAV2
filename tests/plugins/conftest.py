"""Load the scanner-image code (multiav/plugins) the way the images do."""
import importlib.util
import os
import sys

import pytest

PLUGINS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "multiav", "plugins")
sys.path.insert(0, os.path.abspath(os.path.join(PLUGINS_DIR, "common")))


def load_engine(folder):
    # engines may import helper modules that sit next to them (e.g. icap_client)
    folder_path = os.path.abspath(os.path.join(PLUGINS_DIR, folder))
    if folder_path not in sys.path:
        sys.path.insert(0, folder_path)
    path = os.path.join(PLUGINS_DIR, folder, "engine.py")
    spec = importlib.util.spec_from_file_location("engine_{0}".format(folder.replace("-", "_")), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    from multiav_plugin import results
    monkeypatch.setattr(results, "STATE_DIR", str(tmp_path))
    return tmp_path
