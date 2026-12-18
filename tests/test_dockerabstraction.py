import shlex
import sys

from multiav import dockerabstraction
from multiav.core import (CClamAVMalicePlugin, CNationalSoftwareReferenceLibraryMalicePlugin, CPEScanMalicePlugin,
                          CVirusTotalMalicePlugin)
from multiav.dockerabstraction import (CommandResult, DockerContainer, DockerMachineMachine, parse_running_containers,
                                       run_local_command)
from tests.helpers.fakes import FakeMachine, make_config


def make_container(engine_class, config_text=""):
    engine = engine_class(make_config(config_text))
    return DockerContainer(FakeMachine(), engine, 1, "no-net", "net", id_overwrite="multiav-test")


def test_parse_running_containers_should_split_image_and_name():
    output = '"multiav/floss:current,multiav-floss-1"\nmultiav/clamav:current,multiav-clamav-2\n\n'
    assert parse_running_containers(output) == [
        ["multiav/floss:current", "multiav-floss-1"],
        ["multiav/clamav:current", "multiav-clamav-2"],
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
                       "multiav/clamav:current sample")


def test_run_command_should_pass_only_the_file_name_to_the_scanner_image():
    assert make_container(CPEScanMalicePlugin).get_run_and_scan_command("s").endswith("multiav/pescan:current s")


def test_virustotal_key_should_reach_the_container_as_an_environment_variable():
    container = make_container(CVirusTotalMalicePlugin, "[VirusTotal]\nAPI_KEY=abc 123\n")
    args = shlex.split(container.get_run_and_scan_command("lookup ff"))
    assert args[args.index("--env") + 1] == "VT_API_KEY=abc 123"
    assert "--api" not in " ".join(args)


def test_virustotal_without_key_should_not_pass_an_empty_variable():
    command = make_container(CVirusTotalMalicePlugin, "[VirusTotal]\nAPI_KEY=\n").get_run_and_scan_command("x")
    assert "VT_API_KEY" not in command


def test_nsrl_database_should_be_mounted_read_only():
    container = make_container(CNationalSoftwareReferenceLibraryMalicePlugin, "[NSRL]\nDATABASE_PATH=/data/my rds.db\n")
    args = shlex.split(container.get_run_and_scan_command("lookup ff"))
    assert "--volume=/data/my rds.db:/opt/nsrl/rds.db:ro" in args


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
