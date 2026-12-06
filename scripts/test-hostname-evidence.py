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
    # The incoming Intel slice is byte-for-byte identical to the one in the installed universal app.
    source = root / "fixture.c"
    source.write_text('#include <netdb.h>\nint main(void) { struct addrinfo *a = 0; return getaddrinfo(HOST, "443", 0, &a); }')
    for arch, host in [("arm64", "arm.example.org"), ("x86_64", "intel.example.org")]:
        subprocess.run(["xcrun", "clang", "-arch", arch, "-O0", f'-DHOST="{host}"', source, "-o", root / arch], check=True)
    subprocess.run(["lipo", "-create", root / "arm64", root / "x86_64", "-output", old / "Contents/MacOS/Example"], check=True)
    shutil.copyfile(root / "x86_64", new / "Contents/MacOS/Example")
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
    declared = hashlib.sha256(archive.read_bytes()).hexdigest()
    inventory = {"casks": [{"token": "fixture", "sha256": declared, "artifacts": [{"app": ["Example.app"], "target": str(old)}]}]}
    env = dict(os.environ, HOMEBREW_PREFIX=str(root), FIXTURE_ARCHIVE=str(archive),
               FIXTURE_CASK_INFO=json.dumps(inventory))
    def run(*args):
        return subprocess.check_output([binary, *args], env=env, text=True)

    audit = json.loads(run("audit", new, "--json"))
    installed = json.loads(run("audit", old, "--json"))
    hints = {h["architecture"]: h["nearbyHostnames"] for h in installed["nearbyCodeHints"] if h["function"] == "_main"}
    assert hints == {"arm64": ["arm.example.org"], "x86_64": ["intel.example.org"]}, hints
    fetched = json.loads(run("preview", "--fetch", "--json"))[0]["fetched"]
    assert fetched["status"] == "analyzed", fetched.get("reason")
    assert fetched["incomingArtifactSHA256"] == declared and fetched["matchesDeclaredSHA256"] is True
    assert fetched["installedMainExecutableSHA256"] == hashlib.sha256((old / "Contents/MacOS/Example").read_bytes()).hexdigest()
    for evidence in (audit["hostnameEvidence"], fetched["incomingHostnameEvidence"]):
        source = next(f for f in evidence["files"] if f["path"] == "Contents/Resources/Settings.txt")
        assert {m["host"] for m in source["matches"]} == {"stable.example.net", "socket.example.org", "new-api.example.org"}
        assert all(m["offset"] >= 0 for m in source["matches"])
    changes = next(s for s in fetched["changedSections"] if s["title"] == "Hostname sources")
    assert all(s["title"] != "Main executable code hints" for s in fetched["changedSections"])
    assert len(changes["added"]) == 1 and "new-api.example.org" in changes["added"][0], changes
    assert all("Contents/Resources/Settings.txt" not in row for row in changes["removed"] + changes["modified"]), changes
    records = fetched["hostnameChanges"]
    assert any(r["kind"] == "removed" and r["host"] == "arm.example.org" and r["path"] == "Contents/MacOS/Example" for r in records), records
    assert any(r["kind"] == "newHostname" and r["host"] == "new-api.example.org" and r["path"] == "Contents/Resources/Settings.txt" for r in records)
    assert "new.example.net" not in json.dumps(fetched["incomingHostnameEvidence"])
    human = run("preview", "--fetch", "--no-color")
    assert "Contents/Resources/Settings.txt" in human and fetched["incomingArtifactSHA256"] in human
    hostname_lines = [line for line in human.splitlines() if "Hostname sources:" in line]
    added = next(i for i, line in enumerate(hostname_lines) if "new-api.example.org" in line)
    removed = next(i for i, line in enumerate(hostname_lines) if "arm.example.org" in line and "removed from this file" in line)
    assert added < removed, hostname_lines
    bulk = new / "Contents/Resources/Many.txt"
    bulk.write_text("\n".join(f"https://host{i}.example.org/" for i in range(50)))
    (new / "Contents/Resources/Localizable.strings").write_text('"menu.video" = "Play";')
    (new / "Contents/Resources/app.asar").write_bytes(b"archive fixture")
    archive.unlink()
    subprocess.run(["ditto", "-c", "-k", "--keepParent", new, archive], check=True)
    mismatch = json.loads(run("preview", "--fetch", "--json"))[0]["fetched"]
    assert mismatch["status"] == "failed" and "SHA-256" in mismatch["reason"], mismatch
    inventory["casks"][0]["sha256"] = "no_check"
    env["FIXTURE_CASK_INFO"] = json.dumps(inventory)
    human = run("preview", "--fetch", "--no-color")
    assert "no declared checksum" in human
    assert human.count("Hostname sources:") == 12 and "file changes" in human, human
    assert "ASAR archives outside scan scope" in human and "menu.video" not in human
    verbose = run("audit", new, "--verbose")
    assert "Hostnames" in verbose and "ASAR archives outside scan scope" in verbose
    assert verbose.count("  Found in file · ") == 40 and "Use --json for the full index" in verbose
    locations = [line for line in verbose.splitlines() if "Found in file ·" in line]
    assert all("URL authority" in line for line in locations), locations
    assert "--verbose for locations" not in verbose

    signed = make_app(root / "signed", 1, "")
    executable = signed / "Contents/MacOS/Example"
    shutil.copyfile(root / "arm64", executable)
    entitlements = root / "entitlements.plist"
    entitlements.write_bytes(plistlib.dumps({"com.apple.developer.associated-domains": ["webcredentials:accounts.example.org"]}))
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", entitlements, executable], check=True)
    signed_index = json.loads(run("audit", signed, "--json"))["hostnameEvidence"]
    main = next(f for f in signed_index["files"] if f["path"] == "Contents/MacOS/Example")
    names = {m["host"]: m for m in main["matches"]}
    assert names["accounts.example.org"]["associatedDomain"] and not names["accounts.example.org"]["metadataOnly"]
    assert names["www.apple.com"]["metadataOnly"] and names["www.apple.com"]["region"] == "XML document type"
    assert not any(m["region"] in ("Entitlements", "Code signature") and m["bare"] for m in main["matches"])




if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(sys.argv[1]).resolve(), Path(directory))
        print("CLI evidence fixture passed")
