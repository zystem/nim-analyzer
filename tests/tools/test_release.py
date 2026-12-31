"""Tests of the package steps of tools/release.py on small files made here."""
import io
import pathlib
import tarfile
import tempfile
import unittest

import release

COMPILATION = b"const\n  NimMajor* {.intdefine.}: int = 2\n  NimMinor* {.intdefine.}: int = 4\n  NimPatch* {.intdefine.}: int = %d\n"


def tar_of(entries):
    """A gzip tar file of (name, data or None for a folder, kind) entries."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                t.addfile(info)
            elif kind == "link":
                info.type = tarfile.SYMTYPE
                info.linkname = data
                t.addfile(info)
            else:
                info.size = len(data)
                info.mode = 0o755 if kind == "exe" else 0o644
                t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def ar_of(members):
    out = b"!<arch>\n"
    for name, data in members:
        out += name.ljust(16).encode() + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
        out += b"100644".ljust(8) + str(len(data)).ljust(10).encode() + b"`\n" + data
        if len(data) % 2:
            out += b"\n"
    return out


def toolchain(patch=2, extra=()):
    return [("./opt/nim/bin/nim", b"\x7fELF", "exe"),
            ("./opt/nim/bin/nimble", b"\x7fELF", "exe"),
            ("./opt/nim/lib/system.nim", b"", "file"),
            ("./opt/nim/lib/system/compilation.nim", COMPILATION % patch, "file"),
            ("./opt/nim/lib/pure/os.nim", b"", "file"),
            ("./opt/nim/config/nim.cfg", b"", "file"),
            ("./opt/nim/compiler/ast.nim", b"", "file"),
            ("./opt/nim/copying.txt", b"MIT", "file"),
            ("./usr/bin/nim", "/opt/nim/bin/nim", "link"),
            *extra]


class Extract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def deb(self, entries, member="data.tar.gz"):
        path = self.dir / "nim.deb"
        path.write_bytes(ar_of([("debian-binary", b"2.0\n"), ("control.tar.gz", tar_of([])),
                                (member, tar_of(entries))]))
        return path

    def test_takes_only_the_parts_the_analyser_needs(self):
        dest = self.dir / "tc"
        n = release.extract_toolchain(self.deb(toolchain()), dest, 1000)
        got = sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())
        self.assertEqual(got, ["bin/nim", "config/nim.cfg", "copying.txt", "lib/pure/os.nim",
                               "lib/system.nim", "lib/system/compilation.nim"])
        self.assertEqual(n, 6)
        self.assertEqual((dest / "bin/nim").stat().st_mode & 0o777, 0o755)
        self.assertEqual((dest / "lib/system.nim").stat().st_mode & 0o777, 0o644)
        self.assertEqual((dest / "lib/system.nim").stat().st_mtime, 1000)
        self.assertEqual(dest.stat().st_mode & 0o777, 0o755)
        self.assertEqual((dest / "lib").stat().st_mode & 0o777, 0o755)

    def test_other_nim_version_is_refused(self):
        with self.assertRaisesRegex(release.Fail, "Nim 2.4.9"):
            release.extract_toolchain(self.deb(toolchain(patch=9)), self.dir / "tc", 0)

    def test_link_in_the_toolchain_is_refused(self):
        deb = self.deb(toolchain(extra=[("./opt/nim/lib/evil.nim", "/etc/passwd", "link")]))
        with self.assertRaisesRegex(release.Fail, "not a file or a folder"):
            release.extract_toolchain(deb, self.dir / "tc", 0)

    def test_path_that_leaves_the_folder_is_refused(self):
        deb = self.deb(toolchain(extra=[("./opt/nim/lib/../../../../x.nim", b"", "file")]))
        with self.assertRaisesRegex(release.Fail, "leaves"):
            release.extract_toolchain(deb, self.dir / "tc", 0)

    def test_missing_part_is_refused(self):
        entries = [e for e in toolchain() if e[0] != "./opt/nim/config/nim.cfg"]
        with self.assertRaisesRegex(release.Fail, "config/nim.cfg"):
            release.extract_toolchain(self.deb(entries), self.dir / "tc", 0)

    def test_not_a_deb(self):
        path = self.dir / "x.deb"
        path.write_bytes(b"PK\x03\x04")
        with self.assertRaisesRegex(release.Fail, "not a deb"):
            release.deb_data(path)

    def test_deb_without_data(self):
        path = self.dir / "x.deb"
        path.write_bytes(ar_of([("debian-binary", b"2.0\n")]))
        with self.assertRaisesRegex(release.Fail, "no data.tar"):
            release.deb_data(path)


class Unpack(unittest.TestCase):
    def test_writes_the_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            archive = tmp / "nim-analyzer-1.2.3-linux-amd64.tar.gz"
            archive.write_bytes(tar_of([("nim-analyzer-1.2.3-linux-amd64/nim-analyzer", b"BIN", "exe"),
                                        ("nim-analyzer-1.2.3-linux-amd64/LICENSE", b"MIT", "file")]))
            out = tmp / "bin" / "nim-analyzer"
            release.cmd_unpack(type("A", (), {"archive": str(archive), "out": str(out)}))
            self.assertEqual(out.read_bytes(), b"BIN")
            self.assertEqual(out.stat().st_mode & 0o777, 0o755)

    def test_other_name_is_refused(self):
        with self.assertRaisesRegex(release.Fail, "not the name"):
            release.cmd_unpack(type("A", (), {"archive": "x.tar.gz", "out": "y"}))


class Names(unittest.TestCase):
    def test_package_names(self):
        self.assertEqual(release.package_names("1.2.3"),
                         ("nim-analyzer_1.2.3_amd64.deb", "nim-analyzer-1.2.3-1.x86_64.rpm",
                          "nim-analyzer-1.2.3-x86_64.AppImage"))


if __name__ == "__main__":
    unittest.main()
