"""Output shaping for metadata, string and hash lookup engines."""
import sqlite3

import pytest

from multiav_plugin.process import EngineError
from tests.plugins.conftest import load_engine

SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"


def test_fileinfo_should_keep_trid_matches_only():
    output = ("TrID/32 - File Identifier v2.48\nCollecting data from file: x\n"
              " 49.1% (.EXE) Win64 Executable (generic) (10523/12/4)\n 20.4% (.DLL) Win32 Dynamic Link Library\n")
    assert load_engine("fileinfo").parse_trid_output(output) == [
        "49.1% (.EXE) Win64 Executable (generic) (10523/12/4)", "20.4% (.DLL) Win32 Dynamic Link Library"]


def test_fileinfo_should_drop_host_paths_from_exiftool():
    records = [{"SourceFile": "/malware/x", "Directory": "/malware", "FileName": "x", "FileType": "Win64 EXE"}]
    assert load_engine("fileinfo").clean_exiftool(records) == {"FileType": "Win64 EXE"}


def test_floss_should_count_and_cap_strings_per_kind():
    floss = load_engine("floss")
    report = {"strings": {"decoded_strings": [{"string": "s{0}".format(n)} for n in range(floss.MAX_STRINGS_PER_KIND + 5)],
                          "stack_strings": []}}
    summary = floss.summarize(report)
    assert summary["decoded_strings"]["count"] == floss.MAX_STRINGS_PER_KIND + 5
    assert len(summary["decoded_strings"]["strings"]) == floss.MAX_STRINGS_PER_KIND
    assert summary["tight_strings"] == {"count": 0, "strings": []}


def test_virustotal_should_list_only_detecting_engines():
    report = {"data": {"attributes": {
        "sha256": "ab" * 32,
        "last_analysis_date": 0,
        "last_analysis_stats": {"malicious": 1, "undetected": 1, "suspicious": 0},
        "last_analysis_results": {
            "EngineA": {"category": "malicious", "result": "EICAR"},
            "EngineB": {"category": "undetected", "result": None},
        },
    }}}
    summary = load_engine("virustotal").summarize(report)
    assert summary["detections"] == {"EngineA": "EICAR"}
    assert (summary["positives"], summary["total"]) == (1, 2)
    assert summary["permalink"].endswith("ab" * 32)


def test_virustotal_without_key_should_fail_before_any_request(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    with pytest.raises(EngineError, match="API_KEY"):
        load_engine("virustotal").lookup(SHA1, 10)


def test_shadowserver_should_report_unknown_hash_as_not_found():
    assert load_engine("shadow-server").parse_response(SHA1 + "\n") == {"found": False}


def test_shadowserver_should_parse_known_good_record():
    text = SHA1 + ' {"filename":"eicar.com.txt","source":"NIST"}'
    result = load_engine("shadow-server").parse_response(text)
    assert result == {"found": True, "known_good": {"filename": "eicar.com.txt", "source": "NIST"}}


@pytest.fixture
def rds_database(tmp_path):
    path = tmp_path / "rds.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE FILE (sha256 TEXT, sha1 TEXT, md5 TEXT, file_name TEXT, file_size INTEGER)")
    connection.execute("INSERT INTO FILE VALUES (?, ?, ?, ?, ?)",
                       ("C" * 64, SHA1.upper(), "44D88612FEA8A8F36DE82E1278ABB02F", "eicar.com.txt", 68))
    connection.commit()
    connection.close()
    return path


def test_nsrl_should_find_file_by_sha1_case_insensitively(rds_database, monkeypatch):
    nsrl = load_engine("nsrl")
    monkeypatch.setattr(nsrl, "DATABASE_PATH", str(rds_database))
    result = nsrl.lookup(SHA1, 10)
    assert result["found"] is True
    assert result["files"][0]["file_name"] == "eicar.com.txt"


def test_nsrl_should_report_missing_hash(rds_database, monkeypatch):
    nsrl = load_engine("nsrl")
    monkeypatch.setattr(nsrl, "DATABASE_PATH", str(rds_database))
    assert nsrl.lookup("0" * 32, 10) == {"found": False, "files": []}


def test_nsrl_without_database_should_explain_how_to_mount_it(tmp_path, monkeypatch):
    nsrl = load_engine("nsrl")
    monkeypatch.setattr(nsrl, "DATABASE_PATH", str(tmp_path / "missing.db"))
    with pytest.raises(EngineError, match="DATABASE_PATH"):
        nsrl.lookup(SHA1, 10)
