#!/usr/bin/env python3
"""Runs the unittest tests of the tools (tests/tools/) and writes the result
as JUnit XML.

usage: run_tests.py --junit FILE

Exit code 0 when every test passed and at least one ran; the XML file is
written in every case. A skipped test is a failure.
"""
import argparse
import sys
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent


class Result(unittest.TextTestResult):
    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.cases = []
        self._start = 0.0

    def startTest(self, test):
        self._start = time.monotonic()
        super().startTest(test)

    def _record(self, test, kind=None, text=""):
        self.cases.append((test, time.monotonic() - self._start, kind, text))

    def addSuccess(self, test):
        super().addSuccess(test)
        self._record(test)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._record(test, "failure", self._exc_info_to_string(err, test))

    def addError(self, test, err):
        super().addError(test, err)
        self._record(test, "error", self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._record(test, "failure", "skipped: " + reason)


def junit(cases, path):
    suite = ET.Element("testsuite", name="tools", tests=str(len(cases)),
                       failures=str(sum(1 for c in cases if c[2] == "failure")),
                       errors=str(sum(1 for c in cases if c[2] == "error")),
                       time="%.3f" % sum(c[1] for c in cases))
    for test, seconds, kind, text in cases:
        cls, _, name = test.id().rpartition(".")
        case = ET.SubElement(suite, "testcase", classname=cls, name=name, time="%.3f" % seconds)
        if kind:
            lines = text.strip().splitlines()
            ET.SubElement(case, kind, message=lines[-1] if lines else kind).text = text
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--junit", required=True)
    a = ap.parse_args(argv)
    sys.path.insert(0, str(ROOT / "tools"))
    tests = unittest.defaultTestLoader.discover(str(ROOT / "tests" / "tools"),
                                                top_level_dir=str(ROOT / "tests" / "tools"))
    result = unittest.TextTestRunner(resultclass=Result, verbosity=2).run(tests)
    junit(result.cases, Path(a.junit))
    ok = result.wasSuccessful() and not result.skipped and result.testsRun > 0
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
