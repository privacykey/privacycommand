"""Exercise the packaged CLI with two local builds and an offline cask inventory."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile


def make_app(parent, version, config):
    app = parent / "Example.app"
    contents = app / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "Resources").mkdir()
    shutil.copyfile("/bin/echo", contents / "MacOS" / "Example")
    info = {"CFBundleExecutable": "Example", "CFBundleIdentifier": "org.example.fixture",
            "CFBundleShortVersionString": str(version), "CFBundlePackageType": "APPL"}
    (contents / "Info.plist").write_bytes(plistlib.dumps(info))
    (contents / "Resources" / "Settings.txt").write_text(config)
    return app


def check(binary, root):
    old = make_app(root / "before", 1, "https://stable.example.net, wss://socket.example.org/?to=old.example.net")
    new = make_app(root / "after", 2, "https://stable.example.net wss://socket.example.org/?to=new.example.net new-api.example.org")
    archive = root / "incoming.zip"
    subprocess.run(["ditto", "-c", "-k", "--keepParent", new, archive], check=True)
    brew = root / "bin" / "brew"
    brew.parent.mkdir()
    brew.write_text("""#!/bin/sh
case "$1" in
  outdated) echo '{"casks":[{"name":"fixture","installed_versions":["1"],"current_version":"2"}]}' ;;
  info) echo "$FIXTURE_CASK_INFO" ;;
  --cache) echo "$FIXTURE_ARCHIVE" ;;
  fetch) exit 0 ;;
  *) exit 1 ;;
esac
""")
    brew.chmod(0o700)
    inventory = {"casks": [{"token": "fixture", "artifacts": [{"app": ["Example.app"], "target": str(old)}]}]}
    env = dict(os.environ, HOMEBREW_PREFIX=str(root), FIXTURE_ARCHIVE=str(archive),
               FIXTURE_CASK_INFO=json.dumps(inventory))
    def run(*args):
        return subprocess.check_output([binary, *args], env=env, text=True)

    audit = json.loads(run("audit", new, "--json"))
    fetched = json.loads(run("preview", "--fetch", "--json"))[0]["fetched"]
    assert fetched["status"] == "analyzed", fetched.get("reason")
    assert fetched["incomingArtifactSHA256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    for evidence in (audit["hostnameEvidence"], fetched["incomingHostnameEvidence"]):
        source = next(f for f in evidence["files"] if f["path"] == "Contents/Resources/Settings.txt")
        assert {m["host"] for m in source["matches"]} == {"stable.example.net", "socket.example.org", "new-api.example.org"}
        assert all(m["offset"] >= 0 for m in source["matches"])
    changes = next(s for s in fetched["changedSections"] if s["title"] == "Hostname sources")
    assert len(changes["added"]) == 1 and "new-api.example.org" in changes["added"][0], changes
    assert not changes["removed"] and not changes["modified"], changes
    assert "new.example.net" not in json.dumps(fetched["incomingHostnameEvidence"])
    human = run("preview", "--fetch", "--no-color")
    assert "Contents/Resources/Settings.txt" in human and fetched["incomingArtifactSHA256"] in human


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(sys.argv[1]).resolve(), Path(directory))
