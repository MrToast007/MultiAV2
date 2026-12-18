import json
import types

import pytest

from multiav_plugin import cli
from multiav_plugin.process import EngineError
from multiav_plugin.results import Detection

SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"


def make_engine(kind="av", scan=None, lookup=None, update=None, version="1.2,3"):
    engine = types.SimpleNamespace(NAME="fake", KIND=kind, engine_version=lambda: version)
    engine.scan = scan or (lambda path, timeout: Detection(True, "Eicar"))
    if lookup:
        engine.lookup = lookup
    if update:
        engine.update = update
    return engine


def run_main(capsys, argv, engine):
    code = cli.main(argv, engine=engine)
    return code, capsys.readouterr()


@pytest.mark.parametrize("argv, expected", [
    (["sample"], ("scan", "sample", 120)),
    (["scan", "sample"], ("scan", "sample", 120)),
    (["--timeout", "30", "sample"], ("scan", "sample", 30)),
    (["--timeout=45", "scan", "sample"], ("scan", "sample", 45)),
    (["lookup", SHA1], ("lookup", SHA1, 120)),
    (["update"], ("update", None, 120)),
    (["web"], ("web", None, 120)),
    (["--version"], ("version", None, 120)),
])
def test_parse_args_should_accept_every_command_multiav_sends(argv, expected):
    assert cli.parse_args(argv) == expected


@pytest.mark.parametrize("argv", [[], ["--timeout"], ["--timeout", "0", "x"], ["--timeout=abc", "x"],
                                  ["lookup"], ["a", "b"]])
def test_parse_args_should_reject_bad_input(argv):
    with pytest.raises(cli.UsageError):
        cli.parse_args(argv)


def test_main_should_report_usage_errors_with_exit_code_2(capsys):
    code, _out = run_main(capsys, [], make_engine())
    assert code == cli.EXIT_USAGE


def test_scan_should_print_av_report_keyed_by_engine(capsys, tmp_path, state_dir):
    sample = tmp_path / "sample"
    sample.write_bytes(b"x")
    (state_dir / "UPDATED").write_text("20261218")

    code, out = run_main(capsys, [str(sample)], make_engine())

    assert code == cli.EXIT_OK
    assert json.loads(out.out) == {"fake": {"infected": True, "result": "Eicar", "engine": "1.2,3",
                                            "updated": "20261218", "error": ""}}


def test_scan_should_return_data_engines_output_unchanged(capsys, tmp_path, state_dir):
    sample = tmp_path / "sample"
    sample.write_bytes(b"x")
    engine = make_engine(kind="data", scan=lambda path, timeout: {"magic": "data"})

    _code, out = run_main(capsys, [str(sample)], engine)

    assert json.loads(out.out) == {"magic": "data"}


def test_scan_failure_should_still_answer_with_json_error(capsys, tmp_path, state_dir):
    def broken(path, timeout):
        raise EngineError("engine crashed")
    sample = tmp_path / "sample"
    sample.write_bytes(b"x")

    code, out = run_main(capsys, [str(sample)], make_engine(scan=broken))

    assert code == cli.EXIT_OK
    assert json.loads(out.out)["fake"]["error"] == "engine crashed"


def test_scan_of_missing_file_should_report_error(capsys, state_dir):
    _code, out = run_main(capsys, ["does-not-exist"], make_engine())
    assert "file not found" in json.loads(out.out)["fake"]["error"]


def test_lookup_should_lowercase_hash_and_wrap_result(capsys, state_dir):
    seen = []
    engine = make_engine(kind="lookup", lookup=lambda value, timeout: seen.append(value) or {"found": False})

    _code, out = run_main(capsys, ["lookup", SHA1.upper()], engine)

    assert seen == [SHA1]
    assert json.loads(out.out) == {"fake": {"found": False}}


def test_lookup_should_reject_non_hash_input(capsys, state_dir):
    engine = make_engine(kind="lookup", lookup=lambda value, timeout: {})
    _code, out = run_main(capsys, ["lookup", "../../etc/passwd"], engine)
    assert "not an md5" in json.loads(out.out)["fake"]["error"]


def test_lookup_error_should_survive_multiav_result_normalisation(capsys, state_dir):
    from multiav.core import CVirusTotalMalicePlugin
    from tests.helpers.fakes import make_config

    def broken(value, timeout):
        raise EngineError("service down")
    _code, out = run_main(capsys, ["lookup", SHA1], make_engine(kind="lookup", lookup=broken))

    normalized = CVirusTotalMalicePlugin(make_config(""))._normalize_results(json.loads(out.out))
    assert normalized == {"error": "service down"}


def test_update_should_record_date_and_exit_zero(capsys, state_dir):
    calls = []
    code, _out = run_main(capsys, ["update"], make_engine(update=calls.append))

    assert code == cli.EXIT_OK
    assert calls == [cli.DEFAULT_TIMEOUT_SECONDS]
    assert len((state_dir / "UPDATED").read_text()) == len("20261218")


def test_failed_update_should_exit_non_zero_so_multiav_keeps_the_old_image(capsys, state_dir):
    def broken(timeout):
        raise EngineError("mirror down")
    code, out = run_main(capsys, ["update"], make_engine(update=broken))

    assert code == cli.EXIT_FAILED
    assert "mirror down" in out.err
    assert not (state_dir / "UPDATED").exists()


def test_version_line_should_match_what_multiav_parses(capsys, state_dir):
    (state_dir / "BUILDTIME").write_text("20261218")
    _code, out = run_main(capsys, ["--version"], make_engine(version="v4.5, beta"))
    assert out.out.strip() == "fake version v4.5  beta, BuildTime: 20261218"
