#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-rhY-1.0 OR GPL-3.0-or-later
import argparse
import datetime
import hashlib
import json
import os
import shutil
import stat
import sys

SECRET_DIRS = {
    ".ssh", ".gnupg", ".password-store", ".aws", ".kube",
    "google-chrome", "google-chrome-stable", "chromium", "firefox",
    "BraveSoftware", "keyrings",
}
SECRET_FILES = {
    ".netrc", ".authinfo", ".authinfo.gpg", "id_rsa", "id_ed25519",
    "id_ecdsa", "key4.db", "logins.json",
}
SECRET_PREFIXES = ("Login Data", "Cookies")

REPLACEMENTS = {
    "google-chrome": "chromium",
    "google-chrome-stable": "chromium",
}


def is_secret(rel):
    parts = rel.split("/")
    if any(part in SECRET_DIRS for part in parts):
        return True
    name = parts[-1]
    if name in SECRET_FILES:
        return True
    if any(name.startswith(prefix) for prefix in SECRET_PREFIXES):
        return True
    return False


def item_id(root, rel):
    return hashlib.sha256((root + "\n" + rel).encode()).hexdigest()[:16]


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_root(root):
    if not os.path.isdir(root):
        print("source disk missing: " + root)
        sys.exit(2)
    items = []
    apps = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if is_secret(rel):
                continue
            st = os.stat(full)
            items.append({
                "id": item_id(root, rel),
                "root": root,
                "path": rel,
                "size": st.st_size,
                "sha256": file_sha256(full),
                "mode": stat.S_IMODE(st.st_mode),
                "uid": st.st_uid,
                "gid": st.st_gid,
                "mtime": int(st.st_mtime),
            })
    bindir = os.path.join(root, "usr", "bin")
    if os.path.isdir(bindir):
        for name in sorted(os.listdir(bindir)):
            full = os.path.join(bindir, name)
            if os.path.isfile(full) and os.access(full, os.X_OK):
                apps.append(name)
    return items, sorted(set(apps))


def build_groups(items, apps, manifest):
    target = {}
    if manifest:
        for app in manifest.get("apps", []):
            target[app["name"]] = app.get("version")
    exact, replace, missing = [], [], []
    for name in apps:
        if name in target:
            exact.append(name)
        elif name in REPLACEMENTS:
            replace.append({"app": name, "suggested": REPLACEMENTS[name]})
        else:
            missing.append(name)
    decide = []
    seen = {}
    for item in items:
        key = item["path"]
        first = seen.get(key)
        if first is None:
            seen[key] = item
        elif first["sha256"] != item["sha256"]:
            decide.append({
                "path": key,
                "ids": [first["id"], item["id"]],
                "roots": [first["root"], item["root"]],
                "sha256": [first["sha256"], item["sha256"]],
            })
    return {"exact": exact, "replace": replace, "missing": missing, "decide": decide}


def cmd_scan(args):
    items = []
    apps = []
    for root in args.roots:
        root_items, root_apps = scan_root(root)
        items.extend(root_items)
        apps.extend(root_apps)
    manifest = None
    if args.manifest:
        with open(args.manifest) as f:
            manifest = json.load(f)
    inventory = {
        "generated": datetime.datetime.now().isoformat(timespec="seconds"),
        "roots": args.roots,
        "items": items,
        "apps": sorted(set(apps)),
        "groups": build_groups(items, sorted(set(apps)), manifest),
    }
    text = json.dumps(inventory, indent=2)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")
    else:
        print(text)
    print("scan: %d items, %d apps, %d needing decisions" % (
        len(items), len(inventory["apps"]), len(inventory["groups"]["decide"])))


def cmd_diff(args):
    with open(args.old) as f:
        old = json.load(f)
    with open(args.new) as f:
        new = json.load(f)
    old_items = {item["id"]: item for item in old["items"]}
    new_items = {item["id"]: item for item in new["items"]}
    added = [new_items[i]["path"] for i in new_items if i not in old_items]
    removed = [old_items[i]["path"] for i in old_items if i not in new_items]
    changed = []
    for i, item in new_items.items():
        if i in old_items and old_items[i]["sha256"] != item["sha256"]:
            changed.append({
                "id": i,
                "path": item["path"],
                "old_sha256": old_items[i]["sha256"],
                "new_sha256": item["sha256"],
            })
    result = {"added": sorted(added), "removed": sorted(removed), "changed": changed}
    print(json.dumps(result, indent=2))


TMP_PREFIX = ".spacedmigrate-"
TMP_SUFFIX = ".tmp"


def is_temp_name(name):
    return name.startswith(TMP_PREFIX) and name.endswith(TMP_SUFFIX)


def kind_of(path):
    if os.path.islink(path):
        return "link"
    if os.path.isdir(path):
        return "folder"
    return "file"


def conflict(path, src_type, kept_type, **extra):
    entry = {"path": path, "problem": "conflict", "src_type": src_type, "kept_type": kept_type}
    entry.update(extra)
    return entry


def under_blocked(rel, blocked):
    parent = os.path.dirname(rel)
    while parent:
        if blocked.get(parent):
            return True
        parent = os.path.dirname(parent)
    return False


def cleanup_temp(dst):
    if not os.path.isdir(dst):
        return
    for dirpath, dirnames, filenames in os.walk(dst):
        for name in filenames:
            if is_temp_name(name):
                try:
                    os.unlink(os.path.join(dirpath, name))
                except OSError:
                    pass


def cmd_copy(args):
    if not os.path.isdir(args.src):
        print("source disk missing: " + args.src)
        sys.exit(2)
    src_real = os.path.realpath(args.src)
    dst_real = os.path.realpath(args.dst)
    if dst_real == src_real or dst_real.startswith(src_real + os.sep) \
            or src_real.startswith(dst_real + os.sep):
        print("src and dst overlap: " + args.src + " and " + args.dst)
        sys.exit(2)
    cleanup_temp(args.dst)
    dirs = []
    plan = []
    total = 0
    skipped = 0
    for dirpath, dirnames, filenames in os.walk(args.src):
        dirnames.sort()
        for name in sorted(dirnames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, args.src)
            if is_secret(rel):
                continue
            if os.path.islink(full):
                plan.append((rel, full, os.path.join(args.dst, rel), "link"))
                total += os.lstat(full).st_size
            else:
                dirs.append((rel, full))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, args.src)
            if is_secret(rel):
                continue
            dst = os.path.join(args.dst, rel)
            if os.path.islink(full):
                plan.append((rel, full, dst, "link"))
                total += os.lstat(full).st_size
                continue
            if os.path.isfile(dst) and not os.path.islink(dst) \
                    and file_sha256(dst) == file_sha256(full):
                skipped += 1
                continue
            plan.append((rel, full, dst, "file"))
            total += os.path.getsize(full)
    if args.capacity is not None and total > args.capacity:
        report = {
            "status": "insufficient_space",
            "needed": total,
            "capacity": args.capacity,
            "copied": 0,
            "skipped": skipped,
            "unresolved": [],
        }
        write_report(args.report, report)
        sys.exit(2)
    unresolved = []
    copied = 0
    blocked = {}
    for rel, full in dirs:
        if blocked.get(os.path.dirname(rel)):
            continue
        d = os.path.join(args.dst, rel)
        if not os.path.lexists(d):
            os.makedirs(d, exist_ok=True)
            continue
        kept = kind_of(d)
        if kept == "folder":
            continue
        blocked[rel] = True
        unresolved.append(conflict(rel, "folder", kept))
    for rel, full, dst, kind in plan:
        if under_blocked(rel, blocked):
            continue
        dstdir = os.path.dirname(dst) or args.dst
        os.makedirs(dstdir, exist_ok=True)
        if kind == "link":
            target = os.readlink(full)
            if os.path.islink(dst):
                if os.readlink(dst) == target:
                    skipped += 1
                    continue
                unresolved.append(conflict(rel, kind, kind_of(dst),
                                           src_target=target, kept_target=os.readlink(dst)))
                continue
            if os.path.lexists(dst):
                unresolved.append(conflict(rel, kind, kind_of(dst)))
                continue
            os.symlink(target, dst)
            copied += 1
        else:
            if os.path.lexists(dst):
                kept = kind_of(dst)
                if kept != "file":
                    unresolved.append(conflict(rel, kind, kept))
                    continue
                dst_sha = file_sha256(dst)
                if dst_sha == file_sha256(full):
                    skipped += 1
                    continue
                unresolved.append(conflict(rel, kind, kept,
                                           kept_sha256=dst_sha, src_sha256=file_sha256(full)))
                continue
            tmp = os.path.join(dstdir, TMP_PREFIX + os.path.basename(dst) + TMP_SUFFIX)
            shutil.copyfile(full, tmp)
            with open(tmp, "rb") as f:
                os.fsync(f.fileno())
            shutil.copystat(full, tmp)
            os.replace(tmp, dst)
            st = os.stat(full)
            try:
                os.chown(dst, st.st_uid, st.st_gid)
            except OSError:
                unresolved.append({
                    "path": rel,
                    "problem": "ownership",
                    "src_uid": st.st_uid,
                    "src_gid": st.st_gid,
                })
            copied += 1
        if args.fail_after and copied >= args.fail_after:
            report = {
                "status": "interrupted",
                "copied": copied,
                "skipped": skipped,
                "unresolved": unresolved,
            }
            write_report(args.report, report)
            sys.exit(3)
    for rel, full in sorted(dirs, key=lambda item: item[0].count(os.sep), reverse=True):
        if blocked.get(os.path.dirname(rel)):
            continue
        d = os.path.join(args.dst, rel)
        if not os.path.isdir(d):
            continue
        st = os.lstat(full)
        try:
            os.chmod(d, stat.S_IMODE(st.st_mode))
            os.chown(d, st.st_uid, st.st_gid)
        except OSError:
            unresolved.append({
                "path": rel,
                "problem": "ownership",
                "src_uid": st.st_uid,
                "src_gid": st.st_gid,
            })
        try:
            os.utime(d, (st.st_atime, st.st_mtime))
        except OSError:
            pass
    report = {
        "status": "ok",
        "copied": copied,
        "skipped": skipped,
        "unresolved": unresolved,
    }
    write_report(args.report, report)


def write_report(path, report):
    text = json.dumps(report, indent=2)
    if path:
        with open(path, "w") as f:
            f.write(text + "\n")
    print(text)


def main():
    parser = argparse.ArgumentParser(
        prog="spacedmigrate",
        description="Migration rehearsal: scan and diff only read; copy writes to --dst.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_scan = sub.add_parser("scan", description="Read-only: inventory source disks.")
    p_scan.add_argument("roots", nargs="+")
    p_scan.add_argument("--out")
    p_scan.add_argument("--manifest")
    p_scan.set_defaults(func=cmd_scan)
    p_diff = sub.add_parser("diff", description="Read-only: compare two scans by stable ID.")
    p_diff.add_argument("old")
    p_diff.add_argument("new")
    p_diff.set_defaults(func=cmd_diff)
    p_copy = sub.add_parser("copy", description="Writes to --dst: rehearse a migration.")
    p_copy.add_argument("--src", required=True)
    p_copy.add_argument("--dst", required=True)
    p_copy.add_argument("--capacity", type=int)
    p_copy.add_argument("--fail-after", type=int)
    p_copy.add_argument("--report")
    p_copy.set_defaults(func=cmd_copy)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()