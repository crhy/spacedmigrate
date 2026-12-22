import argparse
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile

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

    print("ok")


if __name__ == "__main__":
    main()