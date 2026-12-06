#!/usr/bin/env python3
"""Offline brew executable installed by benchmark-upgrade.py fixture."""
import json
from pathlib import Path
import sys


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
        archive = Path(pins[args[2]]["archivePath"])
        if not archive.is_file():
            raise ValueError(f"missing pinned archive: {archive}")
        if args[0] == "--cache":
            print(archive)
    else:
        raise ValueError(f"unsupported offline brew command: {args!r}")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (KeyError, ValueError, OSError) as error:
        sys.exit(str(error))
