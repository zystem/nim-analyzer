"""Steps of the release job (.github/workflows/release.yml).

  release.py check --tag vX.Y.Z
      the tag, the nimble version, toolVersion and a CHANGELOG.md section
      "## [X.Y.Z]" agree
  release.py smoke --image NAME@sha256:...
      the pushed image prints its version, finds NA003 in examples/demo.nim
      (exit code 1) and writes SARIF that parses
  release.py archive --image NAME@sha256:... --version X.Y.Z --out DIR
      copies the binary out of the image (the archive and the image hold the
      same file), checks its hardening (tools/check_hardening.py) and writes
      DIR/nim-analyzer-X.Y.Z-linux-amd64-musl.tar.gz, byte for byte the same
      for the same commit

Exit 0 on success, 1 when a check fails, 2 on a usage error. Needs git and
docker; programs are started with argument lists, never through a shell.
"""
import argparse
import gzip
import hashlib
import io
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))  # -I leaves the script's folder out
sys.dont_write_bytecode = True  # no __pycache__ in the tree (the release checks it is clean)
import check_hardening  # noqa: E402
BINARY = "/usr/local/bin/nim-analyzer"
TAG = re.compile(r"^v(\d+\.\d+\.\d+)$")
# NAME@sha256:DIGEST, or a local image id sha256:ID (to try the steps without a push)
IMAGE = re.compile(r"^([a-z0-9./_-]+@)?sha256:[0-9a-f]{64}$")

ARCHIVE_README = """nim-analyzer {version}, linux/amd64, musl

This binary was copied out of the image ghcr.io/zystem/nim-analyzer:{version}.
It needs a Nim 2.4.2 toolchain (lib/system.nim and bin/nim) on a musl system.
It takes the first of:

  --nim-prefix:DIR              the toolchain given on the command line
  <folder of the binary>/../lib/nim
  /usr/local/src/nim            the toolchain of the build, as in the image
                                ghcr.io/zystem/nim:2.4.2-alpine

A toolchain of another Nim version is refused with exit code 2. Without a
musl system or Nim 2.4.2, use the image ghcr.io/zystem/nim-analyzer:{version},
or build from source.

Verify this file before use:

  gh attestation verify nim-analyzer-{version}-linux-amd64-musl.tar.gz \\
    --repo zystem/nim-analyzer \\
    --signer-workflow zystem/ci/.github/workflows/release-program.yml
"""


class Fail(Exception):
    pass


def run(args, **kw):
    """Starts a program with an argument list; its output is captured."""
    return subprocess.run(args, check=False, capture_output=True, text=True, **kw)


def need_image(ref):
    if not IMAGE.match(ref):
        raise Fail(f"not an image reference by digest: {ref!r}")


def cmd_check(a):
    m = TAG.match(a.tag)
    if not m:
        raise Fail(f"{a.tag!r} is not a tag vX.Y.Z")
    version = m.group(1)
    nimble = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "nim_analyzer.nimble").read_text(), re.M)
    tool = re.search(r'toolVersion\*\s*=\s*"([^"]+)"', (ROOT / "src/nim_analyzer/report.nim").read_text())
    found = {"nim_analyzer.nimble": nimble and nimble.group(1),
             "src/nim_analyzer/report.nim": tool and tool.group(1)}
    for where, v in found.items():
        if v != version:
            raise Fail(f"{where} says {v!r}, the tag says {version}")
    head = re.compile(r"^## \[%s\] - \d{4}-\d{2}-\d{2}$" % re.escape(version), re.M)
    if not head.search((ROOT / "CHANGELOG.md").read_text()):
        raise Fail(f"CHANGELOG.md has no section '## [{version}] - YYYY-MM-DD'")
    print(f"{a.tag}: nimble, toolVersion and CHANGELOG.md agree")


def cmd_smoke(a):
    need_image(a.image)
    p = run(["docker", "run", "--rm", "--", a.image, "--version"])
    if p.returncode != 0 or not p.stdout.startswith("nim-analyzer "):
        raise Fail(f"--version: exit {p.returncode}: {p.stdout}{p.stderr}")
    print(p.stdout.strip())
    p = run(["docker", "run", "--rm", "--read-only", "--tmpfs", "/tmp",
             "-v", f"{ROOT / 'examples'}:/src:ro", "--", a.image, "--format:sarif", "demo.nim"])
    if p.returncode != 1:
        raise Fail(f"demo.nim: exit {p.returncode}, expected 1 (findings): {p.stderr}")
    rules = [r["ruleId"] for r in json.loads(p.stdout)["runs"][0]["results"]]
    if "NA003" not in rules:
        raise Fail(f"demo.nim: no NA003 in {rules}")
    print(f"demo.nim: exit 1, {rules}")


def binary_from(image, dest):
    p = run(["docker", "create", "--", image])
    if p.returncode != 0:
        raise Fail(f"docker create: {p.stderr}")
    cid = p.stdout.strip()
    try:
        p = run(["docker", "cp", f"{cid}:{BINARY}", str(dest)])
        if p.returncode != 0:
            raise Fail(f"docker cp: {p.stderr}")
    finally:
        run(["docker", "rm", "--", cid])


def cmd_archive(a):
    need_image(a.image)
    if not re.match(r"^\d+\.\d+\.\d+$", a.version):
        raise Fail(f"not a version X.Y.Z: {a.version!r}")
    p = run(["git", "log", "-1", "--format=%ct"], cwd=ROOT)
    if p.returncode != 0:
        raise Fail(f"git log: {p.stderr}")
    mtime = int(p.stdout.strip())  # the date of the commit, not of the build
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    name = f"nim-analyzer-{a.version}-linux-amd64-musl"
    with tempfile.TemporaryDirectory() as tmp:
        exe = pathlib.Path(tmp) / "nim-analyzer"
        binary_from(a.image, exe)
        missing = [k for k, ok in check_hardening.checks(exe.read_bytes()).items() if not ok]
        if missing:
            raise Fail(f"the binary of the image lacks: {', '.join(missing)}")
        members = [("nim-analyzer", exe.read_bytes(), 0o755),
                   ("LICENSE", (ROOT / "LICENSE").read_bytes(), 0o644),
                   ("README.txt", ARCHIVE_README.format(version=a.version).encode(), 0o644)]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for member, data, mode in members:
            info = tarfile.TarInfo(f"{name}/{member}")
            info.size, info.mode, info.mtime = len(data), mode, mtime
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    target = out / f"{name}.tar.gz"
    with open(target, "wb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz:
        gz.write(buf.getvalue())
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    print(f"{target.name} {digest}")


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check")
    p.add_argument("--tag", required=True)
    p = sub.add_parser("smoke")
    p.add_argument("--image", required=True)
    p = sub.add_parser("archive")
    p.add_argument("--image", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv[1:])
    try:
        {"check": cmd_check, "smoke": cmd_smoke, "archive": cmd_archive}[a.cmd](a)
    except (Fail, OSError, ValueError, KeyError) as e:
        print(f"release.py {a.cmd}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
