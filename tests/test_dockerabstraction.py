import sys

from multiav import dockerabstraction
from multiav.core import CAvastMalicePlugin, CClamAVMalicePlugin, CPEScanMalicePlugin
from multiav.dockerabstraction import (CommandResult, DockerContainer, DockerMachineMachine, parse_running_containers,
                                       run_local_command)
from tests.helpers.fakes import FakeMachine, make_config


def make_container(engine_class):
    engine = engine_class(make_config(""))
    return DockerContainer(FakeMachine(), engine, 1, "no-net", "net", id_overwrite="multiav-test")


def test_parse_running_containers_should_split_image_and_name():
    output = '"malice/floss:current,multiav-floss-1"\nmalice/clamav:current,multiav-clamav-2\n\n'
    assert parse_running_containers(output) == [
        ["malice/floss:current", "multiav-floss-1"],
        ["malice/clamav:current", "multiav-clamav-2"],
    ]


def test_run_local_command_should_respect_quoted_arguments():
    command = '"{0}" -c "import sys; print(sys.argv[1])" "two words"'.format(sys.executable)
    result = run_local_command(command)

    assert result.ok
    assert result.output.strip() == "two words"


def test_run_local_command_should_report_failure_exit_codes():
    result = run_local_command([sys.executable, "-c", "import sys; sys.exit(3)"])
    assert result.returncode == 3
    assert not result.ok


def test_run_local_command_should_report_missing_executable():
    assert run_local_command("definitely-not-an-installed-binary-xyz").returncode == 127


def test_run_and_scan_command_should_mount_samples_read_only_on_isolated_network():
    command = make_container(CClamAVMalicePlugin).get_run_and_scan_command("sample")
    assert command == ("docker run --name multiav-test --net no-net --rm -v /tmp/malware:/malware:ro "
                       "malice/clamav:current sample")


def test_run_command_should_include_engine_arguments_and_docker_parameters():
    assert make_container(CPEScanMalicePlugin).get_run_and_scan_command("s").endswith("malice/pescan:current scan s")
    avast_command = make_container(CAvastMalicePlugin).get_run_web_command()
    assert "-v /home/ubuntu/license.avastlic:/etc/avast/license.avastlic" in avast_command


def test_docker_machine_should_quote_remote_commands(monkeypatch):
    calls = []

    def fake_run(command, shell=False):
        calls.append(command)
        return CommandResult(0, "")

    monkeypatch.setattr(dockerabstraction, "run_local_command", fake_run)
    machine = DockerMachineMachine.__new__(DockerMachineMachine)
    machine.id = "worker-1"

    machine.run_command('docker images --format "{{.Repository}} {{.Tag}}"')

    assert calls == [["docker-machine", "ssh", "worker-1", "sudo docker images --format '{{.Repository}} {{.Tag}}'"]]
