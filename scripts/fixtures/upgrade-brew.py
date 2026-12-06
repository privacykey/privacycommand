#!/usr/bin/env python3
"""Offline brew executable installed by benchmark-upgrade.py fixture."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time


def trace_fetch(event, token, hit):
    record = dict(event=event, token=token, hit=hit, timestamp=time.time())
    # O_APPEND and one write per event allow concurrent fetches to share a log.
    with open(os.environ["PC_BENCH_TRACE"], "ab", buffering=0) as trace:
        trace.write((json.dumps(record) + "\n").encode())


def cached_archive(command, token, row):
    archive = Path(row["archivePath"])
    if not archive.is_file():
        raise ValueError(f"missing pinned archive: {archive}")
    scratch = os.environ.get("PC_BENCH_ARCHIVES")
    if not scratch:
        if command == "--cache":
            print(archive)
        return

    # Token text never becomes a filesystem path. Preserve the archive suffix
    # because the real fetcher uses it to choose the extractor.
    key = hashlib.sha256(token.encode()).hexdigest()
    target = Path(scratch) / (key + archive.suffix)
    if command == "--cache":
        print(target)
        return

    hit = target.is_file()
    trace_fetch("fetch-start", token, hit)
    if not hit:
        time.sleep(float(os.environ["PC_BENCH_DELAY"]))
        with tempfile.NamedTemporaryFile(dir=scratch, delete=False) as temp:
            try:
                with archive.open("rb") as source:
                    shutil.copyfileobj(source, temp, length=1024 * 1024)
                temp.close()
                os.replace(temp.name, target)
            finally:
                Path(temp.name).unlink(missing_ok=True)
    trace_fetch("fetch-end", token, hit)


def main(args):
    rows = json.loads((Path(__file__).resolve().parents[1] / "manifest.json").read_bytes())
    pins = {row["token"]: row for row in rows}
    if args in (["outdated", "--json=v2"], ["outdated", "--cask", "--greedy", "--json=v2"]):
        print(json.dumps({"formulae": [], "casks": [
            {"name": row["token"], "installed_versions": [row["installedVersion"]],
             "current_version": row["incomingVersion"]} for row in rows]}))
    elif args[:3] == ["info", "--cask", "--json=v2"] and args[3:]:
        casks = []
        for token in args[3:]:
            row = pins[token]
            app = Path(row["installedPath"])
            casks.append({"token": token, "sha256": row["archiveSHA256"],
                          "artifacts": [{"app": [app.name], "target": str(app)}]})
        print(json.dumps({"casks": casks}))
    elif len(args) == 3 and args[1] == "--cask" and args[0] in ("--cache", "fetch"):
        cached_archive(args[0], args[2], pins[args[2]])
    else:
        raise ValueError(f"unsupported offline brew command: {args!r}")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (KeyError, ValueError, OSError) as error:
        sys.exit(str(error))
