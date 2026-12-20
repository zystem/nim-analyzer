"""Build the analyser twice from the same tree and compare: usage check_repeatable.py JUNIT.

Each build uses its own fresh nimcache and output folder (temporary folders),
with the release command of nim_analyzer.nimble. The two binaries must have
the same SHA-256. Writes one JUnit test case; exit 0 when they match, 1 when
they differ, 2 on a usage error or a failed build. Needs nim and a C compiler.
"""
import hashlib
import pathlib
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent


def build(tmp):
    out = pathlib.Path(tmp) / "nim-analyzer"
    subprocess.run(["nim", "c", "-d:release", "--hints:off",
                    f"--nimcache:{pathlib.Path(tmp) / 'nimcache'}",
                    f"--out:{out}", "src/nim_analyzer.nim"],
                   cwd=ROOT, check=True)
    return hashlib.sha256(out.read_bytes()).hexdigest()


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            first, second = build(a), build(b)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"check_repeatable: build failed: {e}", file=sys.stderr)
        return 2
    same = first == second
    print(f"first  {first}\nsecond {second}\n{'same' if same else 'DIFFERENT'}")
    suite = ET.Element("testsuite", name="repeatable", tests="1",
                       failures="0" if same else "1", errors="0")
    case = ET.SubElement(suite, "testcase", classname="repeatable", name="same-sha256")
    ET.SubElement(ET.SubElement(case, "properties"), "property", name="sha256", value=first)
    if not same:
        ET.SubElement(case, "failure", message=f"{first} != {second}")
    pathlib.Path(argv[1]).parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(argv[1], encoding="utf-8", xml_declaration=True)
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
