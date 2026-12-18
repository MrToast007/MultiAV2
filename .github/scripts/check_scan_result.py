"""Check a scanner image's JSON answer in CI. Usage: check_scan_result.py EXPECT FILE

EXPECT is one of:
  infected  an AV report that detected the EICAR sample
  report    a data report without an error
  any-json  any valid JSON (e.g. FLOSS on a non-PE file reports an error)
  lookup    a hash lookup answer without an error
  error     a JSON error explaining missing configuration (no API key, no database)
"""
import json
import sys


def first_value(report):
    return next(iter(report.values())) if len(report) == 1 else report


def check(expect, report):
    if expect == "any-json":
        return None
    inner = first_value(report)
    error = inner.get("error") if isinstance(inner, dict) else None
    if expect == "error":
        return None if error else "expected a configuration error, got none"
    if error:
        return "unexpected error: {0}".format(error)
    if expect == "infected" and inner.get("infected") is not True:
        return "the EICAR sample was not detected"
    if expect == "lookup" and "found" not in inner:
        return "lookup answer has no 'found' field"
    return None


def main(argv):
    expect, path = argv
    with open(path, encoding="utf-8") as handle:
        report = json.load(handle)
    problem = check(expect, report)
    if problem:
        print(problem)
        return 1
    print("ok: {0}".format(expect))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
