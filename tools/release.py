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
      DIR/nim-analyzer-X.Y.Z-linux-amd64.tar.gz, byte for byte the same for
      the same commit
  release.py unpack --archive FILE --out FILE
      writes the binary of the archive to FILE (the packages are made from
      the same bytes)
  release.py toolchain --out FILE
      downloads the deb of Nim 2.4.2 made by zystem/nim-pkg (pinned by
      SHA-256 here) to FILE; the workflow verifies its attestation
  release.py package --binary FILE --version X.Y.Z --deb FILE --ci DIR
                     --tools DIR --out DIR
      puts bin/nim, lib/ and config/ of that deb into build/package/, then
      makes the deb, the rpm and the AppImage of the binary with
      tools/package.py of zystem/ci (checked out in DIR), each twice with the
      same bytes
  release.py package-smoke --dir DIR --version X.Y.Z
      installs the deb on Debian 12, the rpm on Fedora 43 and runs the
      AppImage on Debian 12, each in a container with no other Nim:
      --version, then examples/demo.nim gives NA003 and exit code 1

Exit 0 on success, 1 when a check fails, 2 on a usage error. Needs git and
docker; programs are started with argument lists, never through a shell.
"""
import argparse
import gzip
import os
import shutil
import urllib.request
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

# The Nim toolchain of the packages: the deb of zystem/nim-pkg (built from the
# nim-lang.org source tarball, glibc 2.28). Its version is the one the analyser
# is built with (the CI image); bump both together.
NIM_VERSION = "2.4.2"
NIM_DEB = ("https://github.com/zystem/nim-pkg/releases/download/nim-2.4.2-r4/nim_2.4.2-4_amd64.deb",
           "4d7cbb935c1ac4d58b256b976d3631062081e386c83c358294cc77eaaebae58a")
# what the analyser needs of a toolchain: bin/nim (it runs `nim icconfig`),
# lib/ and config/; and the licence
TOOLCHAIN_PARTS = ("bin/nim", "lib/", "config/", "copying.txt")
STAGE = ROOT / "build" / "package"
# the containers of package-smoke, by digest (linux/amd64)
DEBIAN = "debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"
FEDORA = "fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5"

ARCHIVE_README = """nim-analyzer {version}, linux/amd64

This binary was copied out of the image ghcr.io/zystem/nim-analyzer:{version}.
It is a static PIE (musl): it runs on any Linux on amd64. It needs a Nim 2.4.2
toolchain (lib/system.nim and bin/nim). It takes the first of:

  --nim-prefix:DIR              the toolchain given on the command line
  <folder of the binary>/../lib/nim
  /usr/local/src/nim            the toolchain of the build, as in the image
                                ghcr.io/zystem/nim:2.4.2-alpine

A toolchain of another Nim version is refused with exit code 2. Without a
Nim 2.4.2 toolchain, use the deb, the rpm or the AppImage of the release
(they hold one), or the image ghcr.io/zystem/nim-analyzer:{version}.

Verify this file before use:

  gh attestation verify nim-analyzer-{version}-linux-amd64.tar.gz \\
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
    name = f"nim-analyzer-{a.version}-linux-amd64"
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


def cmd_unpack(a):
    archive = pathlib.Path(a.archive)
    m = re.match(r"^(nim-analyzer-\d+\.\d+\.\d+-linux-amd64)\.tar\.gz$", archive.name)
    if not m:
        raise Fail(f"not the name of a release archive: {archive.name}")
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember(f"{m.group(1)}/nim-analyzer")
        if not member.isfile():
            raise Fail(f"{member.name} is not a file")
        out = pathlib.Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with tar.extractfile(member) as src, open(out, "wb") as f:
            shutil.copyfileobj(src, f)
    out.chmod(0o755)
    print(f"{sha256_of(out)} {out.name}")


def commit_time():
    p = run(["git", "log", "-1", "--format=%ct"], cwd=ROOT)
    if p.returncode != 0 or not p.stdout.strip().isdigit():
        raise Fail(f"git log: {p.stderr}")
    return int(p.stdout.strip())


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def cmd_toolchain(a):
    url, want = NIM_DEB
    out = pathlib.Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=120) as r, open(out, "wb") as f:  # noqa: S310 (a fixed https URL)
        shutil.copyfileobj(r, f)
    got = sha256_of(out)
    if got != want:
        out.unlink()
        raise Fail(f"{url}: SHA-256 {got}, pinned {want}")
    print(f"{got} {out.name}")


def deb_data(deb):
    """The data.tar.* member of a deb (an ar archive), opened as a tar file."""
    data = pathlib.Path(deb).read_bytes()
    if data[:8] != b"!<arch>\n":
        raise Fail(f"{deb}: not a deb (ar) file")
    pos = 8
    while pos + 60 <= len(data):
        name = data[pos:pos + 16].decode("ascii").strip().rstrip("/")
        size = int(data[pos + 48:pos + 58].decode("ascii").strip())
        if name.startswith("data.tar"):
            return tarfile.open(fileobj=io.BytesIO(data[pos + 60:pos + 60 + size]))
        pos += 60 + size + (size & 1)
    raise Fail(f"{deb}: no data.tar member")


def wanted(rel):
    return any(rel == part or (part.endswith("/") and rel.startswith(part)) for part in TOOLCHAIN_PARTS)


def extract_toolchain(deb, dest, mtime):
    """bin/nim, lib/ and config/ of /opt/nim in the deb into dest, with fixed
    modes and times (the packages are made twice and compared). Only regular
    files and folders; a link or a path that leaves dest is an error."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    count = 0
    with deb_data(deb) as tar:
        for m in tar.getmembers():
            name = m.name[2:] if m.name.startswith("./") else m.name
            if not name.startswith("opt/nim/"):
                continue
            rel = name[len("opt/nim/"):]
            if not rel or not wanted(rel + ("/" if m.isdir() else "")):
                continue
            target = (dest / rel).resolve()
            if dest.resolve() not in target.parents:
                raise Fail(f"{m.name}: leaves the toolchain folder")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(m) as src, open(target, "wb") as f:
                    shutil.copyfileobj(src, f)
                target.chmod(0o755 if m.mode & 0o111 else 0o644)
                count += 1
            else:
                raise Fail(f"{m.name}: not a file or a folder")
    for part in ("bin/nim", "lib/system.nim", "config/nim.cfg", "copying.txt"):
        if not (dest / part).is_file():
            raise Fail(f"the deb has no opt/nim/{part}")
    version = toolchain_version(dest)
    if version != NIM_VERSION:
        raise Fail(f"the toolchain in the deb is Nim {version}, the analyser is built with {NIM_VERSION}")
    for dirpath, dirnames, filenames in os.walk(dest):
        for n in dirnames:
            os.chmod(os.path.join(dirpath, n), 0o755)
        for n in dirnames + filenames:
            os.utime(os.path.join(dirpath, n), (mtime, mtime))
    dest.chmod(0o755)
    os.utime(dest, (mtime, mtime))
    return count


def toolchain_version(prefix):
    text = (prefix / "lib" / "system" / "compilation.nim").read_text()
    parts = [re.search(r"Nim%s\*\s*\{\.intdefine\.\}:\s*int\s*=\s*(\d+)" % k, text) for k in ("Major", "Minor", "Patch")]
    if not all(parts):
        raise Fail("lib/system/compilation.nim has no NimMajor, NimMinor, NimPatch")
    return ".".join(m.group(1) for m in parts)


def cmd_package(a):
    if not re.match(r"^\d+\.\d+\.\d+$", a.version):
        raise Fail(f"not a version X.Y.Z: {a.version!r}")
    got = sha256_of(a.deb)
    if got != NIM_DEB[1]:
        raise Fail(f"{a.deb}: SHA-256 {got}, pinned {NIM_DEB[1]}")
    binary = pathlib.Path(a.binary)
    missing = [k for k, ok in check_hardening.checks(binary.read_bytes()).items() if not ok]
    if missing:
        raise Fail(f"{binary} lacks: {', '.join(missing)}")
    mtime = commit_time()
    toolchain = STAGE / "toolchain"
    n = extract_toolchain(a.deb, toolchain, mtime)
    print(f"toolchain: Nim {NIM_VERSION}, {n} files from {pathlib.Path(a.deb).name}")
    # the AppImage folder: the desktop file and the icon of packaging/appimage,
    # the toolchain in usr/lib/nim (lib/nim beside usr/bin, where package.py
    # puts the binary) and the licence
    appdir = STAGE / "appdir"
    if appdir.exists():
        shutil.rmtree(appdir)
    shutil.copytree(ROOT / "packaging" / "appimage", appdir)
    shutil.copytree(toolchain, appdir / "usr" / "lib" / "nim")
    (appdir / "usr" / "share" / "doc" / "nim-analyzer").mkdir(parents=True)
    shutil.copy2(ROOT / "LICENSE", appdir / "usr" / "share" / "doc" / "nim-analyzer" / "LICENSE")
    out = pathlib.Path(a.out)
    p = subprocess.run([sys.executable, "-I", str(pathlib.Path(a.ci) / "tools" / "package.py"), "build",
                        "--name", "nim-analyzer", "--binary", str(binary), "--version", "v" + a.version,
                        "--arch", "amd64", "--kinds", "deb rpm appimage", "--src", str(ROOT),
                        "--nfpm-config", "packaging/nfpm.yaml",
                        "--appimage-dir", str(appdir.relative_to(ROOT)),
                        "--tools", a.tools, "--out", str(out), "--date", str(mtime)], check=False)
    if p.returncode != 0:
        raise Fail(f"package.py build: exit {p.returncode}")
    for name in package_names(a.version):
        if not (out / name).is_file():
            raise Fail(f"{name} was not made")


def package_names(version):
    return (f"nim-analyzer_{version}_amd64.deb", f"nim-analyzer-{version}-1.x86_64.rpm",
            f"nim-analyzer-{version}-x86_64.AppImage")


def smoke_one(label, image, setup, exe, dist, network, env=()):
    """In a container of `image` with no other Nim: the commands of `setup`
    (argument lists), then `exe --version` prints the version and
    `exe --format:sarif /src/demo.nim` gives NA003 and exit code 1."""
    # the network only where the package manager needs it
    p = run(["docker", "run", "-d", "--rm", "--network", "bridge" if network else "none",
             "-v", f"{dist}:/dist:ro", "-v", f"{ROOT / 'examples'}:/src:ro",
             "--", image, "sleep", "900"])
    if p.returncode != 0:
        raise Fail(f"{label}: docker run: {p.stderr}")
    cid = p.stdout.strip()
    envargs = [x for kv in env for x in ("-e", kv)]
    try:
        for argv in setup:
            q = run(["docker", "exec", cid, *argv])
            if q.returncode != 0:
                raise Fail(f"{label}: {argv[0]}: exit {q.returncode}: {q.stdout}{q.stderr}")
        q = run(["docker", "exec", *envargs, cid, exe, "--version"])
        if q.returncode != 0 or not q.stdout.startswith("nim-analyzer "):
            raise Fail(f"{label}: --version: exit {q.returncode}: {q.stdout}{q.stderr}")
        version = q.stdout.strip()
        q = run(["docker", "exec", *envargs, cid, exe, "--format:sarif", "/src/demo.nim"])
        if q.returncode != 1:
            raise Fail(f"{label}: demo.nim: exit {q.returncode}, expected 1: {q.stderr}")
        rules = [r["ruleId"] for r in json.loads(q.stdout)["runs"][0]["results"]]
        if "NA003" not in rules:
            raise Fail(f"{label}: demo.nim: no NA003 in {rules}")
    finally:
        run(["docker", "rm", "-f", "--", cid])
    print(f"{label}: {version}; demo.nim exit 1, {rules}")


def cmd_package_smoke(a):
    if not re.match(r"^\d+\.\d+\.\d+$", a.version):
        raise Fail(f"not a version X.Y.Z: {a.version!r}")
    dist = pathlib.Path(a.dir).resolve()
    deb, rpm, appimage = package_names(a.version)
    for name in (deb, rpm, appimage):
        if not (dist / name).is_file():
            raise Fail(f"{dist / name} does not exist")
    (dist / appimage).chmod(0o755)
    smoke_one("deb on Debian 12", DEBIAN,
              [["apt-get", "-qq", "update"], ["apt-get", "-qq", "install", "-y", f"/dist/{deb}"]],
              "nim-analyzer", dist, network=True)
    smoke_one("rpm on Fedora 43", FEDORA, [["dnf", "-q", "install", "-y", f"/dist/{rpm}"]],
              "nim-analyzer", dist, network=True)
    # no FUSE in a container: the runtime unpacks itself into /tmp and runs
    smoke_one("AppImage on Debian 12", DEBIAN, [], f"/dist/{appimage}", dist, network=False,
              env=["APPIMAGE_EXTRACT_AND_RUN=1"])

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
    p = sub.add_parser("unpack")
    p.add_argument("--archive", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("toolchain")
    p.add_argument("--out", required=True)
    p = sub.add_parser("package")
    p.add_argument("--binary", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--deb", required=True)
    p.add_argument("--ci", required=True)
    p.add_argument("--tools", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("package-smoke")
    p.add_argument("--dir", required=True)
    p.add_argument("--version", required=True)
    a = ap.parse_args(argv[1:])
    try:
        {"check": cmd_check, "smoke": cmd_smoke, "archive": cmd_archive, "unpack": cmd_unpack, "toolchain": cmd_toolchain,
         "package": cmd_package, "package-smoke": cmd_package_smoke}[a.cmd](a)
    except (Fail, OSError, ValueError, KeyError, tarfile.TarError) as e:
        print(f"release.py {a.cmd}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
