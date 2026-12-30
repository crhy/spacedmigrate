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


def make_tree(root, files):
    for rel, content in files.items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(content)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "disk1")
        make_tree(src, {
            "home/alice/notes.txt": "alice A",
            "home/bob/notes.txt": "bob B",
            "usr/bin/vim": "#!/bin/sh\n",
            "usr/bin/google-chrome": "#!/bin/sh\n",
            ".ssh/id_rsa": "SECRETKEYMATERIAL",
            ".config/google-chrome/Default/Login Data": "chromesecret",
            ".config/mozilla/firefox/profile/key4.db": "ffsecret",
            ".netrc": "netrcsecret",
        })
        os.chmod(os.path.join(src, "usr/bin/vim"), 0o755)
        os.chmod(os.path.join(src, "usr/bin/google-chrome"), 0o755)
        manifest = os.path.join(tmp, "manifest.json")
        with open(manifest, "w") as f:
            json.dump({"apps": [{"name": "vim", "version": "9.0"}]}, f)

        inv1 = os.path.join(tmp, "inv1.json")
        p = run(["scan", src, "--manifest", manifest, "--out", inv1])
        assert p.returncode == 0, p.stderr
        inv = json.load(open(inv1))
        paths = [item["path"] for item in inv["items"]]
        assert ".ssh/id_rsa" not in paths, paths
        assert ".netrc" not in paths, paths
        assert "home/alice/notes.txt" in paths, paths
        text = open(inv1).read()
        for secret in ("SECRETKEYMATERIAL", "chromesecret", "ffsecret", "netrcsecret"):
            assert secret not in text, secret

        assert inv["groups"]["exact"] == ["vim"], inv["groups"]
        assert inv["groups"]["replace"] == [{"app": "google-chrome", "suggested": "chromium"}]
        assert inv["groups"]["missing"] == []
        assert inv["groups"]["decide"] == []

        inv2 = os.path.join(tmp, "inv2.json")
        p = run(["scan", src, "--out", inv2])
        assert p.returncode == 0, p.stderr
        assert json.load(open(inv1))["items"] == json.load(open(inv2))["items"]

        with open(os.path.join(src, "home/alice/notes.txt"), "w") as f:
            f.write("alice CHANGED")
        inv3 = os.path.join(tmp, "inv3.json")
        p = run(["scan", src, "--out", inv3])
        assert p.returncode == 0, p.stderr
        old_by_path = {i["path"]: i for i in inv["items"]}
        new_by_path = {i["path"]: i for i in json.load(open(inv3))["items"]}
        assert new_by_path["home/alice/notes.txt"]["id"] == old_by_path["home/alice/notes.txt"]["id"]
        assert new_by_path["home/alice/notes.txt"]["sha256"] != old_by_path["home/alice/notes.txt"]["sha256"]

        src2 = os.path.join(tmp, "disk2")
        make_tree(src2, {"home/alice/notes.txt": "alice B", "home/carol/notes.txt": "carol C"})
        inv4 = os.path.join(tmp, "inv4.json")
        p = run(["scan", src, src2, "--out", inv4])
        assert p.returncode == 0, p.stderr
        inv4j = json.load(open(inv4))
        decide = inv4j["groups"]["decide"]
        assert len(decide) == 1, decide
        assert decide[0]["path"] == "home/alice/notes.txt"
        assert decide[0]["sha256"][0] != decide[0]["sha256"][1]
        assert decide[0]["roots"] == [src, src2]

        p = run(["scan", os.path.join(tmp, "missing-disk")])
        assert p.returncode == 2, p.returncode
        assert "source disk missing" in p.stdout, p.stdout

    print("ok")


if __name__ == "__main__":
    main()