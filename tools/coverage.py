"""Line coverage of src/ by the tests: usage coverage.py MIN_PERCENT JUNIT.

Builds the analyser with gcov instrumentation (--lineDir:on maps the C lines
back to the .nim lines), runs tests/tanalyzer.nim against that binary, reads
gcov's JSON output (not its text) and counts the lines of the files under src/
only: the compiler sources that the analyser links are left out.

The figure is line coverage as gcov maps it back to the Nim source, not an
exact statement count. gcov's branch counts are not used: they count the
branches of the generated C (bounds, overflow and nil checks, the exception
test after each call), not the branches of the Nim code.

Writes build/coverage.json (per file: lines, covered, the uncovered line
numbers) and a JUnit file with one test case; exit 0 when the share of
covered lines is at least MIN_PERCENT and the tests pass, 1 when it is lower
or the tests fail, 2 on a usage error or a failed build.
Needs nim, gcc and gcov of the same version.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


def gcov_lines(nimcache):
    """{nim file: {line: count}} for the files under src/."""
    lines = {}
    for gcda in sorted(nimcache.glob("*.gcda")):
        out = subprocess.run(["gcov", "--json-format", "--stdout",
                              "--object-directory", str(nimcache), "--", str(gcda)],
                             cwd=nimcache, check=True, capture_output=True, text=True).stdout
        for doc in out.splitlines():
            if not doc.strip():
                continue
            for f in json.loads(doc).get("files", []):
                path = pathlib.Path(f["file"])
                if not path.is_absolute():
                    path = nimcache / path
                path = path.resolve()
                if SRC not in path.parents:
                    continue
                per = lines.setdefault(str(path.relative_to(ROOT)), {})
                for ln in f.get("lines", []):
                    n = ln["line_number"]
                    per[n] = per.get(n, 0) + ln["count"]
    return lines


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        minimum = float(argv[1])
    except ValueError:
        print(__doc__, file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        nimcache = tmp / "nimcache"
        exe = tmp / "nim-analyzer"
        try:
            subprocess.run(["nim", "c", "--hints:off", "--lineDir:on",
                            "--passC:--coverage", "--passL:--coverage",
                            "-d:nimAnalyzerCoverage", f"--nimcache:{nimcache}",
                            f"--out:{exe}", "src/nim_analyzer.nim"],
                           cwd=ROOT, check=True)
            subprocess.run(["nim", "c", "--hints:off",
                            f"--nimcache:{tmp / 'nimcache-test'}",
                            f"--out:{tmp / 'tanalyzer'}", "tests/tanalyzer.nim"],
                           cwd=ROOT, check=True)
        except (OSError, subprocess.CalledProcessError) as e:
            print(f"coverage: build failed: {e}", file=sys.stderr)
            return 2
        tests = subprocess.run([str(tmp / "tanalyzer")], cwd=ROOT,
                               env=dict(os.environ, NIM_ANALYZER_BIN=str(exe)))
        lines = gcov_lines(nimcache)

    report = {}
    total = covered = 0
    for name, per in sorted(lines.items()):
        hit = sorted(n for n, c in per.items() if c > 0)
        missed = sorted(n for n, c in per.items() if c == 0)
        report[name] = {"lines": len(per), "covered": len(hit), "uncovered": missed}
        total += len(per)
        covered += len(hit)
        print(f"{name}: {len(hit)}/{len(per)} lines")
    percent = 100.0 * covered / total if total else 0.0
    ok = tests.returncode == 0 and total > 0 and percent >= minimum
    print(f"total: {covered}/{total} lines, {percent:.1f}% (minimum {minimum:g}%)"
          f"{'' if tests.returncode == 0 else ', the tests FAILED'}")

    (ROOT / "build").mkdir(exist_ok=True)
    (ROOT / "build" / "coverage.json").write_text(json.dumps(
        {"percent": round(percent, 1), "lines": total, "covered": covered,
         "minimum": minimum, "files": report}, indent=1) + "\n")
    suite = ET.Element("testsuite", name="coverage", tests="1",
                       failures="0" if ok else "1", errors="0")
    case = ET.SubElement(suite, "testcase", classname="coverage", name="line-coverage")
    props = ET.SubElement(case, "properties")
    for k, v in (("percent", f"{percent:.1f}"), ("lines", total), ("covered", covered),
                 ("minimum", f"{minimum:g}"), ("tests_exit_code", tests.returncode)):
        ET.SubElement(props, "property", name=k, value=str(v))
    if not ok:
        ET.SubElement(case, "failure",
                      message=f"{percent:.1f}% < {minimum:g}% or the tests failed")
    pathlib.Path(argv[2]).parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(argv[2], encoding="utf-8", xml_declaration=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
