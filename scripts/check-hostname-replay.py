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
    identities, authorities, slice_forms, changes = {}, set(), set(), {}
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
                    for occurrence in match.get("sliceOccurrences", []):
                        form = occurrence["form"]
                        if form in {"URL authority", "associated domain", "hostname with port"}:
                            slice_forms.add((token, side, file["path"], match["host"], occurrence["architecture"], form))
    return identities, authorities, slice_forms, changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("current", type=Path)
    args = parser.parse_args()
    try:
        before_ids, before, before_slices, before_changes = read_report(args.previous)
        after_ids, after, after_slices, after_changes = read_report(args.current)
        if before_ids != after_ids:
            raise ValueError("The two previews must cover the same pinned installed and incoming builds")
    except (KeyError, TypeError, ValueError, OSError) as error:
        parser.exit(2, f"{error}\n")
    lost = sorted(before - after)
    print(f"{len(before_ids)} casks, {len(before)} earlier explicit hostname/file pairs, "
          f"{len(after)} current, {len(lost)} missing")
    for pair in lost:
        print(*pair, sep="\t")
    lost_slices = sorted(before_slices - after_slices)
    print(f"{len(before_slices)} earlier explicit hostname/slice/form records, {len(after_slices)} current, {len(lost_slices)} missing")
    for record in lost_slices:
        print(*record, sep="\t")
    limited = {"earlierOnly", "laterOnly", "coverage incomplete"}
    downgraded = [key for key in before_changes.keys() & after_changes.keys()
                  if before_changes[key] - limited and after_changes[key] <= limited]
    for key in sorted(downgraded):
        print(*key, ",".join(sorted(before_changes[key])), "→", ",".join(sorted(after_changes[key])), sep="\t")
    print(f"{len(downgraded)} previously conclusive file/hostname changes now inconclusive")
    weakened = [key for key in before_changes.keys() & after_changes.keys()
                if "newHostname" in before_changes[key] and after_changes[key] == {"newInFile"}]
    for key in sorted(weakened):
        print(*key, "newHostname → newInFile", sep="\t")
    print(f"{len(weakened)} previously build-wide hostname additions now supported only within one file")
    return int(bool(lost or lost_slices or downgraded or weakened))


if __name__ == "__main__":
    sys.exit(main())
