"""Verdict parsing for each AV engine, from sample command output.

Samples follow the vendors' documented formats; licensed engines could not be
run here, so these pin the parsing, not the vendor's exact wording.
"""
import pytest

from multiav_plugin.results import Detection
from tests.plugins.conftest import load_engine

EICAR_PATH = "/malware/eicar.com"

SCAN_CASES = [
    ("clamav", "/malware/eicar.com: Win.Test.EICAR_HDB-1 FOUND\n", Detection(True, "Win.Test.EICAR_HDB-1")),
    ("clamav", "/malware/clean.txt: OK\n", Detection(False)),
    ("avast", "/malware/eicar.com\tEICAR Test-NOT virus!!!\n", Detection(True, "EICAR Test-NOT virus!!!")),
    ("avast", "/malware/clean.txt\t[OK]\n", Detection(False)),
    ("avast", "", Detection(False)),
    ("drweb", "/malware/eicar.com - infected with EICAR Test File (NOT a Virus!)\n",
     Detection(True, "EICAR Test File (NOT a Virus!)")),
    ("drweb", "/malware/clean.txt - Ok\n", Detection(False)),
    ("mcafee", "/malware/eicar.com ... Found the EICAR test file NOT a virus.\n",
     Detection(True, "EICAR test file NOT a virus")),
    ("mcafee", "/malware/bad.exe ... Found the W32/Generic trojan !!!\n", Detection(True, "W32/Generic")),
    ("mcafee", "Summary report on /malware/clean.txt\n Clean: 1\n", Detection(False)),
    ("escan", "/malware/eicar.com [INFECTED] [EICAR-Test-File]\n", Detection(True, "EICAR-Test-File")),
    ("escan", "/malware/clean.txt [OK]\n", Detection(False)),
    ("windows-defender", "main(): Scanning input\nEngineScanCallback(): Threat Virus:DOS/EICAR_Test_File identified.\n",
     Detection(True, "Virus:DOS/EICAR_Test_File")),
    ("windows-defender", "main(): Scanning input\n", Detection(False)),
    ("ikarus", "Signature 'EICAR-Test-File' found in file '/malware/eicar.com'\n", Detection(True, "EICAR-Test-File")),
    ("ikarus", "Summary: 0 infected\n", Detection(False)),
    ("kaspersky", "Threats found: 1\nThreat name: EICAR-Test-File\n", Detection(True, "EICAR-Test-File")),
    ("kaspersky", "Scanned objects: 1\nThreats found: 0\n", Detection(False)),
]


@pytest.mark.parametrize("folder, output, expected", SCAN_CASES,
                         ids=["{0}-{1}".format(case[0], index) for index, case in enumerate(SCAN_CASES)])
def test_engine_should_parse_scanner_verdict(folder, output, expected):
    assert load_engine(folder).parse_scan_output(output) == expected


def test_avast_should_raise_when_the_file_could_not_be_scanned():
    from multiav_plugin.process import EngineError
    with pytest.raises(EngineError):
        load_engine("avast").parse_scan_output("/malware/x\t[ERROR]\n")


def test_clamav_version_should_keep_engine_and_signature_number():
    assert load_engine("clamav").parse_version("ClamAV 1.4.3/27850/Wed Dec 17 09:25:02 2026\n") == "1.4.3/27850"


def test_drweb_baseinfo_should_report_engine_and_record_count():
    output = "Core engine: 7.00.69.12050\nVirus base records: 11234567\nLast successful update: today\n"
    assert load_engine("drweb").parse_baseinfo(output) == "7.00.69.12050 records 11234567"


def test_mcafee_version_should_read_engine_and_dat():
    output = "Trellix CLS 7.0.6\nAV Engine version: 6900.10283 for Linux64.\nDat set version: 11234 created Dec 17\n"
    assert load_engine("mcafee").parse_version(output) == "6900.10283 dat 11234"


def test_mcafee_dat_index_should_locate_the_zip_and_its_checksum():
    index = ("[AVV-ZIP]\nDATVersion=12000\nFileName=avvdat-12000.zip\n"
             "FilePath=/current/VSCANDAT1000/DAT/0000/\nMD5=C3285677E2A424A4C505360B599E8E87\n")
    assert load_engine("mcafee").read_dat_index(index) == (
        "/current/VSCANDAT1000/DAT/0000/", "avvdat-12000.zip", "c3285677e2a424a4c505360b599e8e87")


def test_escan_version_should_read_the_version_line():
    output = "MicroWorld eScan For Linux Version : 22.0.1400.2378\n"
    assert load_engine("escan").parse_version(output) == "22.0.1400.2378"
