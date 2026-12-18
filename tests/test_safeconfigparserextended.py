from tests.helpers.fakes import make_config

CONFIG = """
[MULTIAV]
DATABASE_PASSWORD=from_file
PATTERN=50%

[VirusTotal]
API_KEY=
"""


def test_gets_should_return_default_for_missing_option():
    assert make_config(CONFIG).gets("MULTIAV", "MISSING", "fallback") == "fallback"


def test_gets_should_return_value_from_file():
    assert make_config(CONFIG).gets("MULTIAV", "DATABASE_PASSWORD", None) == "from_file"


def test_global_option_should_be_overridden_by_environment(monkeypatch):
    monkeypatch.setenv("MULTIAV_DATABASE_PASSWORD", "from_env")
    assert make_config(CONFIG).get("MULTIAV", "DATABASE_PASSWORD") == "from_env"


def test_plugin_option_should_be_overridden_by_environment(monkeypatch):
    monkeypatch.setenv("MULTIAV_VIRUSTOTAL_API_KEY", "secret-key")
    assert make_config(CONFIG).get("VirusTotal", "API_KEY") == "secret-key"


def test_environment_should_provide_options_missing_from_file(monkeypatch):
    monkeypatch.setenv("MULTIAV_DATABASE_PORT", "6543")
    assert make_config(CONFIG).gets("MULTIAV", "DATABASE_PORT", 5432) == "6543"


def test_percent_signs_should_not_be_interpolated():
    assert make_config(CONFIG).get("MULTIAV", "PATTERN") == "50%"
