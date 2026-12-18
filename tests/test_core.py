import json

import pytest

from multiav.core import (AV_SPEED, CClamAVMalicePlugin, CFileInfo, CVirusTotalMalicePlugin, extract_json_object)
from tests.helpers.fakes import FakeContainer, FakeMachine, make_config

CONFIG = """
[ClamAV]
DISABLED=False

[FileInfo]
DISABLED=True

[VirusTotal]
API_KEY=abc
"""

CLAMAV_REPORT = {"clamav": {"infected": True, "result": "Eicar-Signature", "engine": "0.103", "updated": "20260101",
                            "error": ""}}


def make_engine(engine_class, machine):
    engine = engine_class(make_config(CONFIG))
    engine.container = FakeContainer(machine)
    return engine


def test_av_speed_should_be_ordered():
    assert AV_SPEED.ULTRA < AV_SPEED.FAST < AV_SPEED.MEDIUM < AV_SPEED.SLOW < AV_SPEED.ALL


@pytest.mark.parametrize("engine_class, is_disabled", [(CClamAVMalicePlugin, False), (CFileInfo, True)])
def test_is_disabled_should_follow_config(engine_class, is_disabled):
    assert engine_class(make_config(CONFIG)).is_disabled() is is_disabled


def test_extract_json_object_should_strip_surrounding_noise():
    assert extract_json_object('warning: x\n{"a": 1}\ntrailing') == '{"a": 1}'


def test_extract_json_object_should_reject_non_json_output():
    with pytest.raises(ValueError):
        extract_json_object("docker: Error response from daemon")


def test_scan_should_normalize_av_report_and_drop_empty_error():
    machine = FakeMachine(outputs=["noise\n" + json.dumps(CLAMAV_REPORT)])
    result = make_engine(CClamAVMalicePlugin, machine).scan("/tmp/malware/sample")

    assert result == {"infected": True, "result": "Eicar-Signature", "engine": "0.103", "updated": "20260101"}


def test_scan_should_run_sample_through_run_and_scan_command():
    machine = FakeMachine(outputs=[json.dumps(CLAMAV_REPORT)])
    make_engine(CClamAVMalicePlugin, machine).scan("/tmp/malware/sample")

    assert machine.commands == ["docker run scan sample"]


def test_scan_should_return_error_result_on_garbage_output():
    machine = FakeMachine(outputs=["Unable to find image"])
    result = make_engine(CClamAVMalicePlugin, machine).scan("/tmp/malware/sample")

    assert result["error"].startswith("non json result")
    assert result["infected"] is False


def test_scan_in_running_container_should_copy_scan_and_cleanup_without_shell_syntax():
    report = json.dumps(CLAMAV_REPORT)
    machine = FakeMachine(outputs=["", report, ""], max_scans_per_container=4)
    engine = make_engine(CClamAVMalicePlugin, machine)

    result = engine.scan("/tmp/malware/sample")

    assert result["result"] == "Eicar-Signature"
    assert machine.commands == [
        "docker cp /tmp/malware/sample fake-container:/malware/sample",
        "docker exec fake-container /usr/local/bin/avscan --timeout 120 sample",
        "docker exec fake-container rm -f /malware/sample",
    ]
    assert not any(">" in command or "&&" in command for command in machine.commands)


def test_hash_lookup_should_retry_empty_responses(tmp_path):
    sample = tmp_path / "sample"
    sample.write_bytes(b"hello")
    machine = FakeMachine(outputs=["", json.dumps({"virustotal": {"positives": 0}})])

    result = make_engine(CVirusTotalMalicePlugin, machine).scan(str(sample))

    assert result == {"positives": 0}
    assert len(machine.commands) == 2


def test_hash_lookup_should_give_up_after_max_attempts(tmp_path):
    sample = tmp_path / "sample"
    sample.write_bytes(b"hello")
    machine = FakeMachine(outputs=["", "", "", ""])

    result = make_engine(CVirusTotalMalicePlugin, machine).scan(str(sample))

    assert "error" in result
    assert len(machine.commands) == 3
