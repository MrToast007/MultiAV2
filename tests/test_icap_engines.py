import shlex

import pytest

from multiav import images
from multiav.core import CIcapScanner, icap_engine_classes, icap_slug
from multiav.dockerabstraction import DockerContainer
from multiav.safeconfigparserextended import SafeConfigParserExtended
from tests.helpers.fakes import FakeMachine, make_config

ICAP_CONFIG = """
[ICAP:ESET File Security]
URL=icap://10.0.0.5:1344/scan
DISABLED=False

[ICAP:Sophos]
URL=icaps://savdi.local/avscan
MODE=reqmod
DISABLED=True

[ClamAV]
DISABLED=False
"""


def engines(text=ICAP_CONFIG):
    config = make_config(text)
    return [engine_class(config) for engine_class in icap_engine_classes(config)]


def test_each_icap_section_should_become_its_own_engine():
    eset, sophos = engines()
    assert (eset.name, sophos.name) == ("ICAP:ESET File Security", "ICAP:Sophos")
    assert isinstance(eset, CIcapScanner)
    assert (eset.is_disabled(), sophos.is_disabled()) == (False, True)


def test_icap_engines_should_share_one_dockerfile_but_get_their_own_image():
    eset, sophos = engines()
    assert (eset.container_name, sophos.container_name) == ("icap-eset-file-security", "icap-sophos")
    assert images.plugin_folder(eset) == images.plugin_folder(sophos) == "icap"
    args = shlex.split(images.build_image_command(eset))
    assert "multiav/icap-eset-file-security:latest" in args
    assert args[-2].replace("\\", "/").endswith("icap/Dockerfile")


def test_icap_settings_should_reach_the_container_as_environment():
    _eset, sophos = engines()
    container = DockerContainer(FakeMachine(), sophos, 1, "no-net", "net", id_overwrite="multiav-test")
    args = shlex.split(container.get_run_and_scan_command("sample"))

    env = [args[index + 1] for index, arg in enumerate(args) if arg == "--env"]
    assert env == ["ICAP_URL=icaps://savdi.local/avscan", "ICAP_MODE=reqmod", "ICAP_NAME=Sophos"]
    assert args[args.index("--net") + 1] == "net"


def test_icap_url_can_come_from_an_environment_variable(monkeypatch):
    monkeypatch.setenv("MULTIAV_ICAP_SOPHOS_URL", "icap://override/scan")
    _eset, sophos = engines()
    assert sophos.container_environment["ICAP_URL"] == "icap://override/scan"


def test_env_names_for_sections_with_punctuation():
    assert SafeConfigParserExtended.env_name("ICAP:ESET File Security", "URL") == "MULTIAV_ICAP_ESET_FILE_SECURITY_URL"
    assert SafeConfigParserExtended.env_name("VirusTotal", "API_KEY") == "MULTIAV_VIRUSTOTAL_API_KEY"


def test_no_icap_sections_means_no_icap_engines():
    assert engines("[ClamAV]\nDISABLED=False\n") == []


def test_icap_name_without_letters_or_digits_is_rejected():
    with pytest.raises(ValueError):
        icap_slug("---")
