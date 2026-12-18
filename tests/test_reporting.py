import pytest

from multiav.core import PLUGIN_TYPE
from multiav.reporting import (build_pagination, convert_result_rows_to_ui_datastructure, csv_cell, parse_bool,
                               result_has_error)

ROW = {
    "start_date": "Mon Jan 05 10:00:00 2026",
    "end_date": None,
    "md5": "m", "sha1": "s1", "sha256": "s256",
    "name": "sample.exe", "size": "42",
    "result": [
        {"name": "ClamAV", "plugin_type": 1, "infected": True},
        {"name": "Avg", "plugin_type": 1, "infected": False},
        {"name": "Sophos", "plugin_type": 1, "infected": False, "error": "timeout"},
        {"name": "FileInfo", "plugin_type": 2},
    ],
}


def test_statistics_should_ignore_engines_with_errors():
    report = convert_result_rows_to_ui_datastructure([ROW])[0]
    assert report["statistics"] == {"engine_count": 2, "engine_detected_count": 1, "infected": 50}


def test_results_should_be_grouped_by_plugin_type():
    report = convert_result_rows_to_ui_datastructure([ROW])[0]
    assert set(report[PLUGIN_TYPE.AV]) == {"ClamAV", "Avg", "Sophos"}
    assert set(report[PLUGIN_TYPE.METADATA]) == {"FileInfo"}


def test_dates_should_be_parsed():
    report = convert_result_rows_to_ui_datastructure([ROW])[0]
    assert report["start_date"].year == 2026
    assert report["end_date"] is None


@pytest.mark.parametrize("result, expected", [
    ({}, (False, None)),
    ({"error": ""}, (False, None)),
    ({"error": "boom"}, (True, "boom")),
])
def test_result_has_error(result, expected):
    assert result_has_error(result) == expected


@pytest.mark.parametrize("page, limit, total, expected_pages, next_disabled", [
    (0, 20, 0, [1], True),
    (0, 20, 41, [1, 2, 3], False),
    (2, 20, 41, [1, 2, 3], True),
    (5, 10, 200, [1, 4, 5, 6, 7, 8, 20], False),
])
def test_build_pagination(page, limit, total, expected_pages, next_disabled):
    pagination = build_pagination(page, limit, total)
    assert pagination["pages"] == expected_pages
    assert pagination["nextpage_disabled"] is next_disabled


def test_build_pagination_should_clamp_page_beyond_last():
    assert build_pagination(99, 20, 41)["currentpage"] == 3


@pytest.mark.parametrize("value, expected", [
    (True, True), (False, False), ("true", True), ("False", False), ("1", True), ("nope", False),
])
def test_parse_bool(value, expected):
    assert parse_bool(value) is expected


@pytest.mark.parametrize("value, expected", [
    ("clean", "clean"),
    ("a;b\nc", "a,b c"),
    ("=HYPERLINK(1)", "'=HYPERLINK(1)"),
    ("  =cmd|' /C calc'!A0", "'  =cmd|' /C calc'!A0"),
    ("\t=1+1", "'\t=1+1"),
    ("\r@SUM(A1)", "' @SUM(A1)"),
    ("+1", "'+1"),
    ("-", "-"),
    (42, "42"),
])
def test_csv_cell(value, expected):
    assert csv_cell(value) == expected
