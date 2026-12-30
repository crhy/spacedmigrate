# SPDX-License-Identifier: LicenseRef-rhY-1.0 OR GPL-3.0-or-later
import argparse
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(os.path.dirname(HERE), "spacedmigrate.py")
sys.path.insert(0, os.path.dirname(TOOL))
import spacedmigrate


def run(args):
    return subprocess.run([sys.executable, TOOL] + args, capture_output=True, text=True)


def make_tree(root, files):
    for rel, content in files.items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(content)


def snapshot(root):
    snap = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            st = os.stat(full)
            snap[rel] = (spacedmigrate.file_sha256(full), stat.S_IMODE(st.st_mode))
    return snap


def fail_chown(*args):
    raise OSError(1, "Operation not permitted")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "disk")
        make_tree(src, {
            "home/alice/notes.txt": "alice A",
            "home/bob/notes.txt": "bob B",
            "etc/hosts": "127.0.0.1 localhost\n",
            "usr/bin/vim": "#!/bin/sh\n",
            ".ssh/id_rsa": "SECRETKEYMATERIAL",
        })
        os.chmod(os.path.join(src, "etc/hosts"), 0o640)
        os.chmod(os.path.join(src, "usr/bin/vim"), 0o755)
        before = snapshot(src)

        dst = os.path.join(tmp, "target")
        p = run(["copy", "--src", src, "--dst", dst])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        assert report["status"] == "ok", report
        assert report["copied"] == 4, report
        assert report["skipped"] == 0, report
        assert report["unresolved"] == [], report
        for rel, (sha, mode) in before.items():
            if spacedmigrate.is_secret(rel):
                continue
            dstf = os.path.join(dst, rel)
            assert spacedmigrate.file_sha256(dstf) == sha, rel
            assert stat.S_IMODE(os.stat(dstf).st_mode) == mode, rel
            sst = os.stat(os.path.join(src, rel))
            dst_st = os.stat(dstf)
            assert (sst.st_uid, sst.st_gid) == (dst_st.st_uid, dst_st.st_gid), rel
        assert not os.path.exists(os.path.join(dst, ".ssh", "id_rsa"))
        assert snapshot(src) == before, "source changed"

        p = run(["copy", "--src", os.path.join(tmp, "nope"), "--dst", os.path.join(tmp, "d2")])
        assert p.returncode == 2, p.returncode
        assert "source disk missing" in p.stdout, p.stdout

        dst3 = os.path.join(tmp, "d3")
        p = run(["copy", "--src", src, "--dst", dst3, "--capacity", "1"])
        assert p.returncode == 2, p.returncode
        report = json.loads(p.stdout)
        assert report["status"] == "insufficient_space", report
        assert report["needed"] > 1, report
        assert not os.path.exists(dst3) or os.listdir(dst3) == [], report

        dst4 = os.path.join(tmp, "d4")
        p = run(["copy", "--src", src, "--dst", dst4, "--fail-after", "1"])
        assert p.returncode == 3, p.returncode
        report = json.loads(p.stdout)
        assert report["status"] == "interrupted", report
        assert report["copied"] == 1, report
        p = run(["copy", "--src", src, "--dst", dst4])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        assert report["status"] == "ok", report
        assert report["copied"] == 3, report
        assert report["skipped"] == 1, report
        for rel in ("home/alice/notes.txt", "home/bob/notes.txt", "etc/hosts", "usr/bin/vim"):
            assert spacedmigrate.file_sha256(os.path.join(dst4, rel)) == \
                   spacedmigrate.file_sha256(os.path.join(src, rel)), rel
        assert snapshot(src) == before, "source changed on retry"

        dst5 = os.path.join(tmp, "d5")
        os.makedirs(os.path.join(dst5, "home", "alice"))
        with open(os.path.join(dst5, "home", "alice", "notes.txt"), "w") as f:
            f.write("alice EDITED ON TARGET")
        p = run(["copy", "--src", src, "--dst", dst5])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        assert report["status"] == "ok", report
        conflicts = [u for u in report["unresolved"] if u["problem"] == "conflict"]
        assert len(conflicts) == 1, report
        assert conflicts[0]["path"] == "home/alice/notes.txt"
        with open(os.path.join(dst5, "home", "alice", "notes.txt")) as f:
            assert f.read() == "alice EDITED ON TARGET"
        src_sha = spacedmigrate.file_sha256(os.path.join(src, "home", "alice", "notes.txt"))
        assert conflicts[0]["src_sha256"] == src_sha
        assert conflicts[0]["kept_sha256"] != src_sha

        dst6 = os.path.join(tmp, "d6")
        real_chown = spacedmigrate.os.chown
        spacedmigrate.os.chown = fail_chown
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                spacedmigrate.cmd_copy(argparse.Namespace(
                    src=src, dst=dst6, capacity=None, fail_after=None, report=None))
        finally:
            spacedmigrate.os.chown = real_chown
        report = json.loads(buf.getvalue())
        assert report["status"] == "ok", report
        assert any(u["problem"] == "ownership" for u in report["unresolved"]), report

        src7 = os.path.join(tmp, "disk7")
        make_tree(src7, {"small.txt": "s7"})
        big = os.path.join(src7, "big.bin")
        with open(big, "wb") as f:
            f.truncate(64 * 1024 * 1024)
        dst7 = os.path.join(tmp, "d7")
        proc = subprocess.Popen(
            [sys.executable, TOOL, "copy", "--src", src7, "--dst", dst7],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        tmpfile = os.path.join(dst7, ".spacedmigrate-big.bin.tmp")
        deadline = time.time() + 20
        while not os.path.exists(tmpfile) and time.time() < deadline:
            time.sleep(0.005)
        assert os.path.exists(tmpfile), "copy never started writing a temp file"
        proc.kill()
        proc.wait()
        p = run(["copy", "--src", src7, "--dst", dst7])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        assert report["status"] == "ok", report
        assert not [u for u in report["unresolved"] if u["problem"] == "conflict"], report
        assert spacedmigrate.file_sha256(os.path.join(dst7, "big.bin")) == \
               spacedmigrate.file_sha256(big), "half-copied file not finished on retry"
        assert not any(n.endswith(".tmp") for n in os.listdir(dst7)), os.listdir(dst7)

        src8 = os.path.join(tmp, "disk8")
        make_tree(src8, {"data/real.txt": "real8"})
        outside = os.path.join(tmp, "outside.txt")
        with open(outside, "w") as f:
            f.write("OUTSIDE8")
        os.symlink(outside, os.path.join(src8, "outlink"))
        os.symlink("nowhere-9", os.path.join(src8, "broken.link"))
        os.symlink("data", os.path.join(src8, "dirlink"))
        os.makedirs(os.path.join(src8, "emptydir"))
        os.chmod(os.path.join(src8, "emptydir"), 0o750)
        dst8 = os.path.join(tmp, "d8")
        p = run(["copy", "--src", src8, "--dst", dst8])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        assert report["status"] == "ok", report
        assert report["copied"] == 4, report
        assert report["skipped"] == 0, report
        outlink = os.path.join(dst8, "outlink")
        assert os.path.islink(outlink), "link to outside file not kept as a link"
        assert os.readlink(outlink) == outside
        assert open(outlink).read() == "OUTSIDE8"
        broken = os.path.join(dst8, "broken.link")
        assert os.path.islink(broken) and os.readlink(broken) == "nowhere-9", "broken link lost"
        dirlink = os.path.join(dst8, "dirlink")
        assert os.path.islink(dirlink) and os.readlink(dirlink) == "data", "folder link lost"
        empty = os.path.join(dst8, "emptydir")
        assert os.path.isdir(empty), "empty folder lost"
        assert stat.S_IMODE(os.stat(empty).st_mode) == 0o750, "empty folder mode lost"
        assert spacedmigrate.file_sha256(os.path.join(dst8, "data", "real.txt")) == \
               spacedmigrate.file_sha256(os.path.join(src8, "data", "real.txt"))

        src9 = os.path.join(tmp, "disk9")
        make_tree(src9, {"sub/a.txt": "a9"})
        p = run(["copy", "--src", src9, "--dst", os.path.join(src9, "sub")])
        assert p.returncode == 2, p.returncode
        assert "overlap" in p.stdout, p.stdout
        assert not any(n.startswith(".spacedmigrate")
                       for n in os.listdir(os.path.join(src9, "sub"))), "wrote inside src"
        p = run(["copy", "--src", os.path.join(src9, "sub"), "--dst", tmp])
        assert p.returncode == 2, p.returncode
        assert "overlap" in p.stdout, p.stdout
        p = run(["copy", "--src", src9, "--dst", src9])
        assert p.returncode == 2, p.returncode
        assert "overlap" in p.stdout, p.stdout

        base = os.path.join(tmp, "conf")
        os.makedirs(base)

        def conflicts_of(report):
            return [u for u in report["unresolved"] if u["problem"] == "conflict"]

        srcA = os.path.join(base, "srcA")
        make_tree(srcA, {"other.txt": "A other"})
        os.symlink("/etc/hosts", os.path.join(srcA, "link"))
        dstA = os.path.join(base, "dstA")
        make_tree(dstA, {"link": "USER REAL DATA\n"})
        p = run(["copy", "--src", srcA, "--dst", dstA])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        conflicts = conflicts_of(report)
        assert len(conflicts) == 1, report
        assert conflicts[0]["path"] == "link", report
        assert (conflicts[0]["src_type"], conflicts[0]["kept_type"]) == ("link", "file"), report
        assert not os.path.islink(os.path.join(dstA, "link")), "real file destroyed by a link"
        with open(os.path.join(dstA, "link")) as f:
            assert f.read() == "USER REAL DATA\n", "destination content not kept"
        assert spacedmigrate.file_sha256(os.path.join(dstA, "other.txt")) == \
               spacedmigrate.file_sha256(os.path.join(srcA, "other.txt"))

        srcB = os.path.join(base, "srcB")
        make_tree(srcB, {"top.txt": "B top"})
        os.symlink("somewhere", os.path.join(srcB, "lnk"))
        dstB = os.path.join(base, "dstB")
        make_tree(dstB, {"lnk/child.txt": "B child"})
        p = run(["copy", "--src", srcB, "--dst", dstB])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        conflicts = conflicts_of(report)
        assert len(conflicts) == 1, report
        assert conflicts[0]["path"] == "lnk", report
        assert (conflicts[0]["src_type"], conflicts[0]["kept_type"]) == ("link", "folder"), report
        assert os.path.isdir(os.path.join(dstB, "lnk")), "folder destroyed by a link"
        with open(os.path.join(dstB, "lnk", "child.txt")) as f:
            assert f.read() == "B child", "folder content not kept"
        assert spacedmigrate.file_sha256(os.path.join(dstB, "top.txt")) == \
               spacedmigrate.file_sha256(os.path.join(srcB, "top.txt"))

        srcC = os.path.join(base, "srcC")
        make_tree(srcC, {"f.txt": "C NEW"})
        dstC = os.path.join(base, "dstC")
        os.makedirs(dstC)
        outsideC = os.path.join(base, "outsideC.txt")
        with open(outsideC, "w") as f:
            f.write("C OLD TARGET")
        os.symlink(outsideC, os.path.join(dstC, "f.txt"))
        p = run(["copy", "--src", srcC, "--dst", dstC])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        conflicts = conflicts_of(report)
        assert len(conflicts) == 1, report
        assert conflicts[0]["path"] == "f.txt", report
        assert (conflicts[0]["src_type"], conflicts[0]["kept_type"]) == ("file", "link"), report
        assert os.path.islink(os.path.join(dstC, "f.txt")), "destination link replaced"
        with open(outsideC) as f:
            assert f.read() == "C OLD TARGET", "link target overwritten"

        srcD = os.path.join(base, "srcD")
        make_tree(srcD, {"conf/f1.txt": "D1", "conf/deep/f2.txt": "D2"})
        dstD = os.path.join(base, "dstD")
        make_tree(dstD, {"conf": "I AM A FILE\n", "keep.txt": "D keep"})
        p = run(["copy", "--src", srcD, "--dst", dstD])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        conflicts = conflicts_of(report)
        assert len(conflicts) == 1, report
        assert conflicts[0]["path"] == "conf", report
        assert (conflicts[0]["src_type"], conflicts[0]["kept_type"]) == ("folder", "file"), report
        with open(os.path.join(dstD, "conf")) as f:
            assert f.read() == "I AM A FILE\n", "destination file destroyed by a folder"
        assert not os.path.exists(os.path.join(dstD, "conf", "f1.txt")), "copied below a conflict"
        with open(os.path.join(dstD, "keep.txt")) as f:
            assert f.read() == "D keep", "sibling file lost"

        srcE = os.path.join(base, "srcE")
        make_tree(srcE, {"doc": "E file"})
        dstE = os.path.join(base, "dstE")
        make_tree(dstE, {"doc/inside.txt": "E inside"})
        p = run(["copy", "--src", srcE, "--dst", dstE])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        conflicts = conflicts_of(report)
        assert len(conflicts) == 1, report
        assert conflicts[0]["path"] == "doc", report
        assert (conflicts[0]["src_type"], conflicts[0]["kept_type"]) == ("file", "folder"), report
        with open(os.path.join(dstE, "doc", "inside.txt")) as f:
            assert f.read() == "E inside", "folder destroyed by a file"

        srcF = os.path.join(base, "srcF")
        make_tree(srcF, {"ro/a.txt": "F a", "ro/deep/b.txt": "F b"})
        os.chmod(os.path.join(srcF, "ro"), 0o500)
        dstF = os.path.join(base, "dstF")
        p = run(["copy", "--src", srcF, "--dst", dstF])
        assert p.returncode == 0, p.stderr
        report = json.loads(p.stdout)
        assert report["status"] == "ok", report
        assert not conflicts_of(report), report
        assert report["copied"] == 2, report
        for rel in ("ro/a.txt", "ro/deep/b.txt"):
            assert spacedmigrate.file_sha256(os.path.join(dstF, rel)) == \
                   spacedmigrate.file_sha256(os.path.join(srcF, rel)), rel
        assert stat.S_IMODE(os.stat(os.path.join(dstF, "ro")).st_mode) == 0o500
        assert int(os.stat(os.path.join(dstF, "ro")).st_mtime) == \
               int(os.stat(os.path.join(srcF, "ro")).st_mtime), "folder time not preserved"

    print("ok")


if __name__ == "__main__":
    main()