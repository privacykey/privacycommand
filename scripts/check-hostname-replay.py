"""Check that a new analyzer still finds explicit authorities on identical app builds."""
import argparse
import json
from pathlib import Path
import sys


def read_report(path):
    with path.open() as source:
        rows = json.load(source)
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{path.name}: expected a nonempty preview --fetch --json array")
    identities, authorities, changes = {}, set(), {}
    for row in rows:
        token, result = row["token"], row["fetched"]
        if token in identities or result["status"] != "analyzed":
            raise ValueError(f"{path.name}: duplicate or unanalyzed cask {token}")
        identities[token] = (result["installedMainExecutableSHA256"], result["incomingArtifactSHA256"])
        if any(not isinstance(value, str) or len(value) != 64 or
               any(ch not in "0123456789abcdef" for ch in value) for value in identities[token]):
            raise ValueError(f"{path.name}: {token} lacks build digests")
        for change in result["hostnameChanges"]:
            key = (token, change["path"], change["host"], change.get("architecture", ""))
            kinds = changes.setdefault(key, set())
            limited = change.get("sliceChange") in ("earlierOnly", "laterOnly") or change.get("completeSliceForms") is False
            kinds.add("coverage incomplete" if limited else change["kind"])
        for side in ("installed", "incoming"):
            files = result[side + "HostnameEvidence"]["files"]
            for file in files:
                for match in file["matches"]:
                    if match.get("inURL") or match.get("associatedDomain") or match.get("hostWithPort"):
                        authorities.add((token, side, file["path"], match["host"]))
    return identities, authorities, changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("current", type=Path)
    args = parser.parse_args()
    try:
        before_ids, before, before_changes = read_report(args.previous)
        after_ids, after, after_changes = read_report(args.current)
        if before_ids != after_ids:
            raise ValueError("The two previews must cover the same pinned installed and incoming builds")
    except (KeyError, TypeError, ValueError, OSError) as error:
        parser.exit(2, f"{error}\n")
    lost = sorted(before - after)
    print(f"{len(before_ids)} casks, {len(before)} earlier explicit hostname/file pairs, "
          f"{len(after)} current, {len(lost)} missing")
    for pair in lost:
        print(*pair, sep="\t")
    limited = {"earlierOnly", "laterOnly", "coverage incomplete"}
    downgraded = [key for key in before_changes.keys() & after_changes.keys()
                  if before_changes[key] - limited and after_changes[key] <= limited]
    for key in sorted(downgraded):
        print(*key, ",".join(sorted(before_changes[key])), "→", ",".join(sorted(after_changes[key])), sep="\t")
    print(f"{len(downgraded)} previously conclusive file/hostname changes now inconclusive")
    return int(bool(lost or downgraded))


if __name__ == "__main__":
    sys.exit(main())
