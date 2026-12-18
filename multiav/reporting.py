"""Pure helpers turning database rows into the structures the web UI renders."""
import datetime
import math

from multiav.core import PLUGIN_TYPE

DATE_FORMAT = "%a %b %d %H:%M:%S %Y"
PERCENT = 100
PAGINATION_NEIGHBOURS = 2


def parse_report_date(value):
    if value is None:
        return None
    return datetime.datetime.strptime(value, DATE_FORMAT)


def result_has_error(result):
    error = result.get("error", "")
    if error == "" or error is None:
        return False, None
    return True, error


def plugin_type_to_string(plugin_type):
    return PLUGIN_TYPE(plugin_type).name.lower()


def _new_report(scan_result):
    report = {
        "start_date": parse_report_date(scan_result['start_date']),
        "end_date": parse_report_date(scan_result['end_date']),
        "hashes": {
            "md5": scan_result['md5'],
            "sha1": scan_result['sha1'],
            "sha256": scan_result['sha256'],
        },
        "file": {
            "name": scan_result['name'],
            "size": scan_result['size'],
        },
        "statistics": {
            "engine_count": 0,
            "engine_detected_count": 0,
        },
    }
    for plugin_type in PLUGIN_TYPE:
        report[plugin_type] = {}
    return report


def _add_engine_result(report, res_obj):
    plugin_type = PLUGIN_TYPE(int(res_obj["plugin_type"]))
    report[plugin_type][res_obj["name"]] = res_obj

    if plugin_type != PLUGIN_TYPE.AV:
        return

    has_error, _error = result_has_error(res_obj)
    if has_error:
        return

    report["statistics"]["engine_count"] += 1
    if res_obj.get("infected"):
        report["statistics"]["engine_detected_count"] += 1


def convert_result_rows_to_ui_datastructure(rows):
    result_array = []
    for scan_result in rows:
        report = _new_report(scan_result)

        for res_obj in scan_result['result']:
            _add_engine_result(report, res_obj)

        statistics = report["statistics"]
        if statistics["engine_count"] != 0:
            statistics["infected"] = int(statistics["engine_detected_count"] / statistics["engine_count"] * PERCENT)
        else:
            statistics["infected"] = 0

        result_array.append(report)

    return result_array


def build_pagination(page, limit, total_reports):
    """Build the pagination model for the "last reports" page.

    page is zero based; the returned page numbers are one based for the UI.
    """
    total_pages = max(1, math.ceil(total_reports / limit))
    page = min(max(page, 0), total_pages - 1)
    current = page + 1

    first_neighbour = max(1, current - PAGINATION_NEIGHBOURS)
    last_neighbour = min(total_pages, current + PAGINATION_NEIGHBOURS)
    pages = {1, total_pages} | set(range(first_neighbour, last_neighbour + 1))

    return {
        "currentpage": current,
        "backpage": max(1, current - 1),
        "backpage_disabled": current == 1,
        "nextpage": min(total_pages, current + 1),
        "nextpage_disabled": current == total_pages,
        "pages": sorted(pages),
    }


def parse_bool(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def csv_cell(value):
    """Keep the ; separated format intact and prevent spreadsheet formula injection (OWASP)."""
    text = str(value).replace(";", ",").replace("\n", " ").replace("\r", " ")
    stripped = text.lstrip()
    is_plain_dash = stripped != "" and stripped.strip("-") == ""
    if stripped[:1] in CSV_FORMULA_TRIGGERS and not is_plain_dash:
        return "'" + text
    if text[:1] == "\t":
        return "'" + text
    return text
