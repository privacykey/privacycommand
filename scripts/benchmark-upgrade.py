#!/usr/bin/env python3
"""Compare two release CLIs against the same offline Homebrew fixture on macOS.

fixture MANIFEST NEW_CORPUS_DIR  (verify local artifacts and create offline brew shim)
run CORPUS BASELINE CANDIDATE NEW_OUTPUT_DIR [--trials 3]
check CORPUS REPORT [REPORT ...]  (also accepts reports produced independently)

CORPUS/bin/brew must be an executable offline shim implementing outdated, info,
--cache and fetch against local files. manifest.json is an array of casks with
token, installedVersion, incomingVersion, installedPath, archivePath,
installedExecutableSHA256 and archiveSHA256. In the input manifest, paths can
be absolute or relative to its parent directory. Supply existing .app bundles
and the corresponding incoming cask archives. Use the same immutable installed
bundles, archives, shim, machine and build configuration for both binaries.
Each run uses an isolated report cache. By default archives are prepopulated.
--cold-fetch-delay SECONDS starts each binary/trial with empty archive storage,
then models cold fetches by delaying and copying local files. Use the fixture
subcommand to install the current shim for this mode. --repeat measures the
second invocation against the same archive and report caches. Kernel filesystem
caches remain warm. Results include extraction, subprocesses and JSON output.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import plistlib
import shutil
import statistics
import sys
import tempfile
import time


COMMAND = ["upgrade", "--dry-run", "--max-risk", "medium", "--json"]
METRICS = ("elapsed_s", "user_s", "system_s", "cpu_s", "max_rss_mib")


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def read_manifest(path):
    rows = json.loads(path.read_bytes())
    pins = {row["token"]: row for row in rows}
    if not pins or len(pins) != len(rows):
        raise ValueError("manifest requires unique nonempty cask inventory")
    return pins


def make_fixture(manifest, corpus):
    pins = read_manifest(manifest)
    for token, row in pins.items():
        app = (manifest.parent / row["installedPath"]).resolve(strict=True)
        archive = (manifest.parent / row["archivePath"]).resolve(strict=True)
        with (app / "Contents/Info.plist").open("rb") as stream:
            executable = plistlib.load(stream)["CFBundleExecutable"]
        if not executable or Path(executable).name != executable or executable == "..":
            raise ValueError(f"{token}: invalid CFBundleExecutable")
        if digest(app / "Contents/MacOS" / executable) != row["installedExecutableSHA256"]:
            raise ValueError(f"{token}: installed executable differs from manifest")
        if digest(archive) != row["archiveSHA256"]:
            raise ValueError(f"{token}: archive differs from manifest")
        row.update(installedPath=str(app), archivePath=str(archive))

    corpus.mkdir(parents=True, exist_ok=False)
    (corpus / "manifest.json").write_text(json.dumps(list(pins.values()), indent=2) + "\n")
    (corpus / "bin").mkdir()
    shim = corpus / "bin/brew"
    shutil.copyfile(Path(__file__).parent / "fixtures/upgrade-brew.py", shim)
    shim.chmod(0o755)


def read_report(path, pins):
    rows = json.loads(path.read_bytes())
    if sorted(row["token"] for row in rows) != sorted(pins):
        raise ValueError(f"{path}: cask inventory differs from manifest")
    for row in rows:
        token = row["token"]
        pin = pins[token]
        fetched = row["fetched"]
        expected = {
            "status": "analyzed",
            "installedMainExecutableSHA256": pin["installedExecutableSHA256"],
            "incomingArtifactSHA256": pin["archiveSHA256"],
            "matchesDeclaredSHA256": True,
        }
        if any(fetched.get(key) != value for key, value in expected.items()):
            raise ValueError(f"{path}: {token} missing analysis or incorrect identity")
        if (row["installedVersion"], row["availableVersion"], row["path"]) != (
            pin["installedVersion"], pin["incomingVersion"], pin["installedPath"]
        ):
            raise ValueError(f"{path}: {token} installed path or version differs from pin")
        for side in ("installedHostnameEvidence", "incomingHostnameEvidence"):
            if not fetched[side]["files"]:
                raise ValueError(f"{path}: {token} missing {side} files")
        decision = row["gate"]["decision"]
        if row["upgrade"] != {"held": "held", "cleared": "dry-run"}[decision]:
            raise ValueError(f"{path}: {token} inconsistent gate and upgrade")
    return rows


def difference(a, b, path="$"):
    if type(a) is not type(b):
        return path
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return f"{path} keys {sorted(a.keys() ^ b.keys())}"
        for key in a:
            mismatch = difference(a[key], b[key], f"{path}.{key}")
            if mismatch:
                return mismatch
    elif isinstance(a, list):
        if len(a) != len(b):
            return f"{path} length"
        for index, (left, right) in enumerate(zip(a, b)):
            mismatch = difference(left, right, f"{path}[{index}]")
            if mismatch:
                return mismatch
    elif a != b:
        return path
    return None


def compare(reference, rows, path):
    mismatch = difference(reference, rows)
    if mismatch:
        raise ValueError(f"{path}: report differs at {mismatch}")


def timed_run(binary, environment, output, log):
    with output.open("xb") as stdout, log.open("xb") as stderr:
        actions = [(os.POSIX_SPAWN_DUP2, stdout.fileno(), 1),
                   (os.POSIX_SPAWN_DUP2, stderr.fileno(), 2)]
        start = time.monotonic()
        pid = os.posix_spawn(str(binary), [str(binary), *COMMAND], environment,
                             file_actions=actions)
        _, status, usage = os.wait4(pid, 0)
        elapsed = time.monotonic() - start
    return {
        "exit": os.waitstatus_to_exitcode(status),
        "elapsed_s": elapsed,
        "user_s": usage.ru_utime,
        "system_s": usage.ru_stime,
        "cpu_s": usage.ru_utime + usage.ru_stime,
        "max_rss_mib": usage.ru_maxrss / (1024 ** 2),
    }


def phase_intervals(events, phase):
    starts, intervals = {}, {}
    for event in events:
        token = event["token"]
        if event["event"] == phase + "-start":
            if token in starts or token in intervals:
                raise ValueError(f"duplicate {phase} start for {token}")
            starts[token] = event["timestamp"]
        elif event["event"] == phase + "-end":
            start = starts.pop(token)
            end = event["timestamp"]
            if end < start:
                raise ValueError(f"invalid {phase} timestamps for {token}")
            intervals[token] = (start, end)
    if starts:
        raise ValueError(f"incomplete {phase} span for {sorted(starts)}")
    return intervals


def trace_metrics(log, trace, pins, cold):
    prefix = "upgrade-trace "
    events = [json.loads(line[len(prefix):]) for line in log.read_text(errors="replace").splitlines()
              if line.startswith(prefix)]
    scans = phase_intervals(events, "scan")
    metrics = {"cache_hit_tokens": sorted({e["token"] for e in events if e["event"] == "cache-hit"})
               if events else None}
    if trace is None:
        return metrics

    fetches = [json.loads(line) for line in trace.read_text().splitlines()]
    downloads = phase_intervals([e for e in fetches if not e["hit"]], "fetch")
    if set(downloads) != (set(pins) if cold else set()):
        raise ValueError(f"{trace}: unexpected cold downloads for this trial")
    # A strictly positive measured overlap excludes adjacent file operations.
    download_scan = [(token, other) for token, (start, end) in downloads.items()
                     for other, (scan_start, scan_end) in scans.items() if other != token
                     and max(start, scan_start) < min(end, scan_end)]
    metrics.update(fetch_calls=sum(e["event"] == "fetch-start" for e in fetches),
                   cold_downloads=len(downloads), overlapping_download_scan=download_scan if scans else None)
    return metrics


def benchmark(args, pins):
    if sys.platform != "darwin" or args.trials < 1:
        raise ValueError("run requires macOS and a positive number of trials")
    shim = args.corpus / "bin/brew"
    if not shim.is_file() or not os.access(shim, os.X_OK):
        raise ValueError(f"offline brew shim missing or non-executable: {shim}")
    cold = args.cold_fetch_delay is not None
    if cold:
        if not math.isfinite(args.cold_fetch_delay) or args.cold_fetch_delay < 0:
            raise ValueError("cold fetch delay must be finite and nonnegative")
        current_shim = Path(__file__).parent / "fixtures/upgrade-brew.py"
        if digest(shim) != digest(current_shim):
            raise ValueError("cold trials require the current shim; use the fixture command")
    binaries = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    environment = dict(os.environ, HOMEBREW_PREFIX=str(args.corpus.resolve()),
                       HOMEBREW_NO_AUTO_UPDATE="1")
    for key in ("PC_BENCH_ARCHIVES", "PC_BENCH_DELAY", "PC_BENCH_TRACE"):
        environment.pop(key, None)
    args.output.mkdir(parents=True, exist_ok=False)
    result = {
        "command": COMMAND, "platform": platform.platform(), "machine": platform.machine(),
        "manifest_sha256": digest(args.corpus / "manifest.json"), "shim_sha256": digest(shim),
        "cold_fetch_delay_s": args.cold_fetch_delay, "repeat": args.repeat,
        "binary_sha256": {name: digest(path) for name, path in binaries.items()},
        "measurement": "Darwin wait4 user/system CPU includes accounted waited descendants. "
                       "max_rss_mib is the kernel high-water RSS in bytes divided by 1048576, "
                       "not a sum of concurrent process-tree memory. No cache flush.",
        "runs": [],
    }
    reference = None
    phases = ("first", "repeat") if args.repeat else ("first",)
    for i in range(args.trials):
        order = list(binaries) if i % 2 == 0 else list(reversed(binaries))
        for name in order:
            with tempfile.TemporaryDirectory(dir=args.output) as scratch:
                env = environment.copy()
                root = Path(scratch).resolve()
                env["PRIVACYCOMMAND_UPGRADE_CACHE_DIR"] = str(root / "reports")
                if cold or args.repeat:
                    env["PRIVACYCOMMAND_UPGRADE_TRACE"] = "1"
                if cold:
                    archives = root / "archives"
                    archives.mkdir()
                    env.update(PC_BENCH_ARCHIVES=str(archives), PC_BENCH_DELAY=str(args.cold_fetch_delay))
                for phase in phases:
                    stem = f"{name}-{i + 1}" + ("-repeat" if phase == "repeat" else "")
                    trace = None
                    if cold:
                        trace = (args.output / f"{stem}.fetch.jsonl").resolve()
                        trace.touch(exist_ok=False)
                        env["PC_BENCH_TRACE"] = str(trace)
                    path = args.output / f"{stem}.json"
                    log = args.output / f"{stem}.log"
                    metrics = timed_run(binaries[name], env, path, log)
                    if metrics["exit"] not in (0, 3):
                        raise ValueError(f"{stem} exited {metrics['exit']}; see its log")
                    rows = read_report(path, pins)
                    held = any(row["gate"]["decision"] == "held" for row in rows)
                    if metrics["exit"] != (3 if held else 0):
                        raise ValueError(f"{stem}: exit disagrees with gate")
                    if reference is None:
                        reference = rows
                    else:
                        compare(reference, rows, path)
                    if cold or args.repeat:
                        metrics.update(trace_metrics(log, trace, pins, phase == "first"))
                    result["runs"].append(dict(binary=name, phase=phase, trial=i + 1, **metrics))
                    print(stem, metrics, flush=True)
    result["medians"] = {}
    for name in binaries:
        for phase in phases:
            runs = [r for r in result["runs"] if r["binary"] == name and r["phase"] == phase]
            label = name + ("-repeat" if phase == "repeat" else "")
            result["medians"][label] = {key: statistics.median(r[key] for r in runs) for key in METRICS}
    (args.output / "metrics.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result["medians"], indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    methods = parser.add_subparsers(dest="method", required=True)
    fixture = methods.add_parser("fixture")
    fixture.add_argument("manifest", type=Path)
    fixture.add_argument("corpus", type=Path)
    run = methods.add_parser("run")
    for field in ("corpus", "baseline", "candidate", "output"):
        run.add_argument(field, type=Path)
    run.add_argument("--trials", type=int, default=3)
    run.add_argument("--cold-fetch-delay", type=float, metavar="SECONDS",
                     help="simulate offline download latency with an empty archive cache")
    run.add_argument("--repeat", action="store_true",
                     help="time a second invocation that reuses the first invocation's scratch caches")
    check = methods.add_parser("check")
    check.add_argument("corpus", type=Path)
    check.add_argument("reports", type=Path, nargs="+")
    args = parser.parse_args()
    if args.method == "fixture":
        make_fixture(args.manifest, args.corpus)
        return
    pins = read_manifest(args.corpus / "manifest.json")
    if args.method == "run":
        benchmark(args, pins)
    else:
        reference = read_report(args.reports[0], pins)
        for path in args.reports[1:]:
            compare(reference, read_report(path, pins), path)
        print(f"{len(args.reports)} report(s) verified across {len(pins)} pinned casks")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError) as error:
        sys.exit(str(error))
