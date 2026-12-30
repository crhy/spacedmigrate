# SPDX-License-Identifier: LicenseRef-rhY-1.0 OR GPL-3.0-or-later
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(os.path.dirname(HERE), "spacedmigrate.py")


def run(args):
    return subprocess.run([sys.executable, TOOL] + args, capture_output=True, text=True)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "disk")
        os.makedirs(os.path.join(src, "home", "alice"))
        with open(os.path.join(src, "a.txt"), "w") as f:
            f.write("A1")
        with open(os.path.join(src, "b.txt"), "w") as f:
            f.write("B1")

        old = os.path.join(tmp, "old.json")
        p = run(["scan", src, "--out", old])
        assert p.returncode == 0, p.stderr

        with open(os.path.join(src, "a.txt"), "w") as f:
            f.write("A2")
        os.remove(os.path.join(src, "b.txt"))
        with open(os.path.join(src, "home", "alice", "c.txt"), "w") as f:
            f.write("C1")

        new = os.path.join(tmp, "new.json")
        p = run(["scan", src, "--out", new])
        assert p.returncode == 0, p.stderr

        p = run(["diff", old, new])
        assert p.returncode == 0, p.stderr
        d = json.loads(p.stdout)
        assert d["added"] == ["home/alice/c.txt"], d
        assert d["removed"] == ["b.txt"], d
        assert len(d["changed"]) == 1, d
        assert d["changed"][0]["path"] == "a.txt"
        assert d["changed"][0]["old_sha256"] != d["changed"][0]["new_sha256"]

        oldj = json.load(open(old))
        newj = json.load(open(new))
        old_a = [i for i in oldj["items"] if i["path"] == "a.txt"][0]
        new_a = [i for i in newj["items"] if i["path"] == "a.txt"][0]
        assert d["changed"][0]["id"] == old_a["id"] == new_a["id"]

    print("ok")


if __name__ == "__main__":
    main()