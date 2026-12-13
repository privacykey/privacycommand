"""Exercise the packaged CLI with two local builds and an offline cask inventory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pty
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time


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


def check_upgrade_baseline_reuse(binary, root, env):
    # The staged incoming v2 is unpacked at a temporary path that disappears
    # when the first command exits. An installed v2 then has local edits.
    work = root / "baseline-reuse"
    v1 = make_app(work / "installed-v1", 1, "https://first.example.org/")
    v2 = make_app(work / "shipped-v2", 2, "https://shipped.example.org/")
    v3 = make_app(work / "shipped-v3", 3, "https://shipped.example.org/")
    main = Path("Contents/MacOS/Example")
    helper = Path("Contents/Helpers/Worker")
    resource = Path("Contents/Resources/Settings.txt")
    shutil.copyfile("/usr/bin/true", v2 / main)
    for app in (v2, v3):
        (app / helper).parent.mkdir()
        shutil.copyfile(root / "arm64", app / helper)

    def archive(app, version):
        path = work / f"v{version}.zip"
        subprocess.run(["ditto", "-c", "-k", "--keepParent", app, path], check=True)
        return path

    def run_gate(installed, incoming, version, cache, *, fetch=True):
        declared = hashlib.sha256(incoming.read_bytes()).hexdigest()
        info = {"token": "fixture", "sha256": declared,
                "artifacts": [{"app": ["Example.app"], "target": str(installed)}]}
        outdated = {"name": "fixture", "installed_versions": [str(version)], "current_version": str(version + 1)}
        settings = dict(env, FIXTURE_ARCHIVE=str(incoming), FIXTURE_CASK_INFO=json.dumps({"casks": [info]}),
                        FIXTURE_OUTDATED=json.dumps({"casks": [outdated]}), PRIVACYCOMMAND_UPGRADE_TRACE="1",
                        PRIVACYCOMMAND_UPGRADE_CACHE_DIR=str(cache))
        command = ["upgrade", "--dry-run", "--max-risk", "medium"] if fetch else ["preview", "--max-risk", "9"]
        result = subprocess.run([binary, *command, "--json"], env=settings, capture_output=True, text=True)
        assert result.returncode in (0, 3), result.stderr
        report = json.loads(result.stdout)
        row, = report
        assert row["path"] == str(installed), row
        assert (row["installedVersion"], row["availableVersion"]) == (str(version), str(version + 1))
        if fetch:
            assert row["gate"]["basis"] == "incoming" and row["fetched"]["status"] == "analyzed", row
            assert row["fetched"]["incomingArtifactSHA256"] == declared and row["fetched"]["matchesDeclaredSHA256"]
        else:
            assert "fetched" not in row and row["gate"]["basis"] == "installed" and row["gate"]["maxRisk"] == 9
            assert row["gate"]["score"] == row["summary"]["riskScore"]
        events = [json.loads(line.removeprefix("upgrade-trace ")) for line in result.stderr.splitlines()
                  if line.startswith("upgrade-trace ")]
        return report, events, result.returncode

    cache = work / "isolated-cache"
    first, _, _ = run_gate(v1, archive(v2, 2), 1, cache)
    installed = work / "installed-v2" / "Example.app"
    shutil.copytree(v2, installed)
    (installed / resource).write_text("https://localchange.example.org/")
    shutil.copyfile(root / "x86_64", installed / helper)
    incoming = archive(v3, 3)
    warm, events, status = run_gate(installed, incoming, 2, cache)
    repeat, repeat_events, repeat_status = run_gate(installed, incoming, 2, cache)
    uncached, disabled_events, disabled_status = run_gate(installed, incoming, 2, "")
    assert (warm, status) == (repeat, repeat_status) == (uncached, disabled_status), "cache changed the v2-to-v3 report"
    for traced in (events, repeat_events):
        hits = [(e["token"], e["side"]) for e in traced if e["event"] == "cache-hit"]
        assert set(hits) == {("fixture", "installed")}, traced
        assert [e["event"] for e in traced if e["event"] in ("scan-start", "scan-end")] == ["scan-start", "scan-end"]
    assert all(e["event"] != "cache-hit" for e in disabled_events), disabled_events

    # Without --fetch the numeric gate judges the installed build itself.
    preview, preview_events, preview_status = run_gate(installed, incoming, 2, cache, fetch=False)
    assert preview[0]["summary"] == uncached[0]["summary"]
    assert preview_status == (3 if preview[0]["summary"]["riskScore"] > 9 else 0)
    assert all(e["event"] not in ("cache-hit", "scan-start", "scan-end") for e in preview_events), preview_events

    def file(index, relative):
        return next(item for item in index["files"] if item["path"] == str(relative))

    shipped = first[0]["fetched"]["incomingHostnameEvidence"]
    local = warm[0]["fetched"]["installedHostnameEvidence"]
    assert file(shipped, main)["sha256"] == file(local, main)["sha256"] == hashlib.sha256((v2 / main).read_bytes()).hexdigest()
    for relative, original, changed in ((resource, "shipped.example.org", "localchange.example.org"),
                                        (helper, "arm.example.org", "intel.example.org")):
        before = {m["host"] for m in file(shipped, relative)["matches"]}
        after = {m["host"] for m in file(local, relative)["matches"]}
        assert original in before - after and changed in after - before, (relative, before, after)
        assert any(d["path"] == str(relative) and d["host"] == changed
                   for d in warm[0]["fetched"]["hostnameChanges"]), relative


def check(binary, root, cache_only=False):
    old = make_app(root / "before 'installed'", 1, "https://stable.example.net, wss://socket.example.org/?to=old.example.net")
    new = make_app(root / "after", 2, "https://stable.example.net wss://socket.example.org/?to=new.example.net new-api.example.org")
    for app in (old, new):
        (app / "Contents/Resources/Retained.txt").write_text("arm.example.org")
        (app / "Contents/Resources/URLs.txt").write_text(
            r"//user.example.net:secret.example.net@real.example.org/path.example.org?key=query.example.org "
            r"https:\/\/escaped.example.org\/path.example.org?q=escapedquery.example.org "
            r'<a href=\"https://nightly.iina.io\"> https://newline.example.org\n '
            r'https%3A%2F%2Fpct.example.org%2Fpath%3Fq%3Dprivate.example.com lib//README.md')
        payload = {"endpoint": 'https://real.example.org/search?q=café&token=private.example.net',
                   "backup": 'https://fallback.example.org/search?q="a"&token=secret.example.org'}
        for name, escape in (("Literal", False), ("Escaped", True)):
            (app / f"Contents/Resources/{name}.json").write_text(json.dumps(payload, ensure_ascii=escape))
        # These two JSON spellings decode to the same URL, including its userinfo delimiters.
        escaped_authority = r'{"url":"https://name.example.org\u003apass.example.org\u0040login\u002eexample.org/x?q=private.example.org"}'
        literal_authority = json.dumps(json.loads(escaped_authority))
        for filename, text in (("EscapedAuthority.json", escaped_authority), ("LiteralAuthority.json", literal_authority)):
            (app / "Contents/Resources" / filename).write_text(text)
        uri = "https://user.example.org:pass.example.org@login.example.org:443/path.example.net?q=secret.example.org#private.example.net"
        # Every single-character escape is a different source spelling of the same JSON string.
        values = [json.dumps(uri[:i])[1:-1] + f"\\u{ord(ch):04X}" + json.dumps(uri[i + 1:])[1:-1]
                  for i, ch in enumerate(uri)]
        (app / "Contents/Resources/AuthoritySpellings.json").write_text('["' + '","'.join(values) + '"]')
        quoted_uri = "https://user.example.net'j:pass.example.net@api%2eexample.org/p/'person.example.net'/tail?q=O'Reilly&token=private.example.net"
        (app / "Contents/Resources/QuotedURL.txt").write_text(quoted_uri)
        (app / "Contents/Resources/QuotedURL.json").write_text(json.dumps({"endpoint": quoted_uri}))
        urls = [f"https://service.example.org/{opening}person.profile.net{closing}/read?token=payload.example.net"
                for opening, closing in [('"', '"'), ("<", ">"), ("%22", "%22"), ("%3C", "%3E")]]
        fields = {"Endpoints": urls, "Backup": ["https://backup.example.org/"]}
        (app / "Contents/Resources/URLFields.json").write_text(json.dumps(fields))
        for name, fmt in [("XMLURLFields.plist", plistlib.FMT_XML), ("BinaryURLFields.plist", plistlib.FMT_BINARY)]:
            (app / "Contents/Resources" / name).write_bytes(plistlib.dumps(fields, fmt=fmt))
    # The incoming Intel slice is byte-for-byte identical to the one in the installed universal app.
    source = root / "fixture.c"
    source.write_text('#include <netdb.h>\n__attribute__((used)) static const char shared[] = "shared.example.net";\n__attribute__((used)) static const char commonURL[] = "https://stable.example.org/";\nint main(void) { struct addrinfo *a = 0; return getaddrinfo(HOST, "443", 0, &a); }')
    # A large optional path section should stay in JSON without burying hostname changes in text.
    demo_paths = [f"/Library/Fixture/AuditResource{i}" for i in range(15)]
    with source.open("a") as handle:
        handle.write('\n__attribute__((used, noinline)) const char *encoded_endpoint(void) { return "https://encoded%2Eexample%2Eorg/feed"; }\n')
        article = json.dumps({"html": "<a href='https://zzlinks.example.org/a?next=https://private.example.net/'>more</a>"})
        handle.write("\n__attribute__((used, noinline)) int embedded_link(void) { struct addrinfo *a = 0; "
                     f"return getaddrinfo({json.dumps(article)}, \"443\", 0, &a); }}\n")
        direct_link = "<a href=https&colon;&sol;&sol;zzdirect&period;example&period;org&quest;t&equals;private.example.net>"
        handle.write("\n__attribute__((used, noinline)) int direct_link(void) { struct addrinfo *a = 0; "
                     f"return getaddrinfo({json.dumps(direct_link)}, \"443\", 0, &a); }}\n")
        handle.write("\n#if defined(__arm64__)\n")
        for i, value in enumerate(demo_paths):
            handle.write(f'__attribute__((used)) static const char path{i}[] = "{value}";\n')
        handle.write("#endif\n")
    for arch, host in [("arm64", "arm.example.org"), ("x86_64", "intel.example.org")]:
        subprocess.run(["xcrun", "clang", "-arch", arch, "-O0", f'-DHOST="{host}"', source, "-o", root / arch], check=True)
    subprocess.run(["lipo", "-create", root / "arm64", root / "x86_64", "-output", old / "Contents/MacOS/Example"], check=True)
    shutil.copyfile(root / "x86_64", new / "Contents/MacOS/Example")
    for app in (old, new):
        helper = app / "Contents/Helpers/Worker"
        helper.parent.mkdir()
        shutil.copyfile(root / "x86_64", helper)
    archive = root / "incoming.zip"
    subprocess.run(["ditto", "-c", "-k", "--keepParent", new, archive], check=True)
    brew = root / "bin" / "brew"
    brew.parent.mkdir()
    brew.write_text("""#!/bin/sh
case "$1" in
  outdated) echo "$FIXTURE_OUTDATED" ;;
  info) echo "$FIXTURE_CASK_INFO" ;;
  --cache) echo "$FIXTURE_ARCHIVE" ;;
  fetch) exit 0 ;;
  *) exit 1 ;;
esac
""")
    brew.chmod(0o700)
    declared = hashlib.sha256(archive.read_bytes()).hexdigest()
    inventory = {"casks": [{"token": "fixture", "sha256": declared, "artifacts": [{"app": ["Example.app"], "target": str(old)}]}]}
    outdated = {"name": "fixture", "installed_versions": ["1"], "current_version": "2"}
    env = dict(os.environ, HOMEBREW_PREFIX=str(root), FIXTURE_OUTDATED=json.dumps({"casks": [outdated]}), FIXTURE_ARCHIVE=str(archive),
               FIXTURE_CASK_INFO=json.dumps(inventory), PRIVACYCOMMAND_UPGRADE_CACHE_DIR="")
    check_upgrade_baseline_reuse(binary, root, env)
    if cache_only:
        return
    def run(*args):
        return subprocess.check_output([binary, *args], env=env, text=True)

    audit = json.loads(run("audit", new, "--json"))
    installed = json.loads(run("audit", old, "--json"))
    hints = {h["architecture"]: h["nearbyHostnames"] for h in installed["nearbyCodeHints"] if h["function"] == "_main"}
    assert hints == {"arm64": ["arm.example.org"], "x86_64": ["intel.example.org"]}, hints
    saved = root / "review.json"
    (brew.parent / "privacycommand").symlink_to(binary)

    def check_inspect_example(human, expected_args, evidence):
        commands = [line.strip() for line in human.splitlines() if line.strip().startswith("privacycommand inspect ")]
        assert len(commands) == 1 and "--fetch --json output saved as review.json" in human, commands
        args = shlex.split(commands[0])
        assert args == ["privacycommand", "inspect", "review.json", "fixture", *expected_args], args
        shell_env = dict(env, PATH=str(brew.parent) + os.pathsep + env["PATH"])
        output = subprocess.check_output(["/bin/sh", "-c", commands[0]], cwd=root, env=shell_env, text=True)
        assert evidence in output, output

    saved.write_text(run("preview", "--fetch", "--json"))
    fetched = json.loads(saved.read_text())[0]["fetched"]
    # Keep the hostname in the same file but remove its arm64 evidence. The public replay
    # check must catch a regression that a whole-file hostname comparison would miss.
    checker = Path(__file__).with_name("check-hostname-replay.py")
    subprocess.run([sys.executable, checker, saved, saved], capture_output=True, check=True)
    audit_file = root / "audit.json"
    audit_file.write_text(json.dumps(audit))
    subprocess.run([sys.executable, checker, audit_file, audit_file], capture_output=True, check=True)
    mismatched_file = root / "wrong-identity-audit.json"
    mismatched_file.write_text(json.dumps(dict(audit, mainExecutableSHA256="0" * 64)))
    mismatch = subprocess.run([sys.executable, checker, audit_file, mismatched_file], capture_output=True, text=True)
    assert mismatch.returncode == 2 and "different identities" in mismatch.stderr
    altered = json.loads(saved.read_text())
    earlier = altered[0]["fetched"]["installedHostnameEvidence"]
    main = next(f for f in earlier["files"] if f["path"] == earlier["mainExecutablePath"])
    url = next(m for m in main["matches"] if m["host"] == "stable.example.org")
    assert {o["architecture"] for o in url["sliceOccurrences"]} == {"x86_64", "arm64"}
    url["sliceOccurrences"] = [o for o in url["sliceOccurrences"] if o["architecture"] != "arm64"]
    comparison = root / "changed-slice.json"
    comparison.write_text(json.dumps(altered))
    replay = subprocess.run([sys.executable, checker, saved, comparison], capture_output=True, text=True)
    assert replay.returncode == 1 and "stable.example.org\tarm64\tURL authority" in replay.stdout, replay
    component = "Contents/MacOS/Example"
    inspect_args = ["inspect", saved, "fixture", "incoming", "intel.example.org", component]
    encoded = json.loads(run("inspect", saved, "fixture", "incoming", "encoded.example.org", component, "--json"))
    assert encoded["instructionReferences"]["total"] >= 1 and not encoded["nearbyFunctions"], encoded
    for side, args in (("incoming", []), ("installed", ["--arch", "arm64", "--app", old])):
        article = json.loads(run("inspect", saved, "fixture", side, "zzlinks.example.org", component, *args, "--json"))
        assert article["instructionReferences"]["total"] >= 1 and article["nearbyFunctions"] == ["_embedded_link"], article
    article_hints = [h for h in installed["nearbyCodeHints"] if h["function"] == "_embedded_link"]
    assert {h["architecture"] for h in article_hints} == {"arm64", "x86_64"}
    assert all(h["nearbyHostnames"] == ["zzlinks.example.org"] for h in article_hints), article_hints
    for arch in ("arm64", "x86_64"):
        direct = json.loads(run("inspect", saved, "fixture", "installed", "zzdirect.example.org", component,
                                "--arch", arch, "--app", old, "--json"))
        assert direct["instructionReferences"]["total"] >= 1 and direct["nearbyFunctions"] == ["_direct_link"], direct
    direct_hints = [h for h in installed["nearbyCodeHints"] if h["function"] == "_direct_link"]
    assert {h["architecture"] for h in direct_hints} == {"arm64", "x86_64"}
    assert all(h["nearbyHostnames"] == ["zzdirect.example.org"] for h in direct_hints), direct_hints
    resource = json.loads(run("inspect", saved, "fixture", "incoming", "new-api.example.org",
                              "Contents/Resources/Settings.txt", "--json"))
    assert resource["source"] == "resource" and resource["match"]["offset"] >= 0 and resource["verifiedArchiveSHA256"] == declared
    assert resource["fileSHA256"] == hashlib.sha256((new / "Contents/Resources/Settings.txt").read_bytes()).hexdigest()
    context = json.loads(run(*inspect_args, "--json"))
    assert context["architecture"] == "x86_64" and context["verifiedArchiveSHA256"] == declared
    assert context["nearbyFunctions"] == ["_main"] and context["instructionReferences"]["total"] >= 1
    assert context["fileSHA256"] == hashlib.sha256((new / component).read_bytes()).hexdigest()
    installed_context = json.loads(run("inspect", saved, "fixture", "installed", "arm.example.org", component, "--app", old, "--json"))
    assert installed_context["architecture"] == "arm64" and "verifiedArchiveSHA256" not in installed_context
    wrong_parent = subprocess.run([binary, "inspect", saved, "fixture", "installed", "intel.example.org",
                                   "Contents/Helpers/Worker", "--app", new], env=env, capture_output=True)
    assert wrong_parent.returncode != 0 and not wrong_parent.stdout
    wrong_slice = subprocess.run([binary, *inspect_args, "--arch", "arm64"], env=env, capture_output=True)
    assert wrong_slice.returncode != 0 and not wrong_slice.stdout
    wrong_app = subprocess.run([binary, *inspect_args, "--app", old], env=env, capture_output=True)
    assert wrong_app.returncode != 0 and not wrong_app.stdout
    # Compare real CLI batching against the same bytes submitted as a single upgrade.
    # Each cask has its own installed bundle but shares the same immutable archive.
    siblings = ["peer-a", "peer-b", "peer-c"]
    batch = list(inventory["casks"])
    for token in siblings:
        copy = root / token / old.name
        shutil.copytree(old, copy)
        batch.append({"token": token, "sha256": declared, "artifacts": [{"app": [old.name], "target": str(copy)}]})
    env["FIXTURE_OUTDATED"] = json.dumps({"casks": [outdated, *(dict(outdated, name=token) for token in siblings)]})
    env["FIXTURE_CASK_INFO"] = json.dumps({"casks": batch})
    together = json.loads(run("preview", "--fetch", "--json"))
    assert {record["token"] for record in together} == {"fixture", *siblings}
    for record in together:
        other = record["fetched"]
        assert other["status"] == "analyzed", other.get("reason")
        for key in ("hostnameChanges", "installedHostnameEvidence", "incomingHostnameEvidence"):
            assert fetched[key] == other[key], (record["token"], key)
    env["FIXTURE_OUTDATED"] = json.dumps({"casks": [outdated]})
    env["FIXTURE_CASK_INFO"] = json.dumps(inventory)
    assert fetched["status"] == "analyzed", fetched.get("reason")
    assert fetched["incomingArtifactSHA256"] == declared and fetched["matchesDeclaredSHA256"] is True
    assert fetched["installedMainExecutableSHA256"] == hashlib.sha256((old / "Contents/MacOS/Example").read_bytes()).hexdigest()
    for evidence in (audit["hostnameEvidence"], fetched["incomingHostnameEvidence"]):
        source = next(f for f in evidence["files"] if f["path"] == "Contents/Resources/Settings.txt")
        assert {m["host"] for m in source["matches"]} == {"stable.example.net", "socket.example.org", "new-api.example.org"}
        assert all(m["offset"] >= 0 for m in source["matches"])
        urls = next(f for f in evidence["files"] if f["path"] == "Contents/Resources/URLs.txt")
        assert {m["host"] for m in urls["matches"]} == {"real.example.org", "escaped.example.org", "nightly.iina.io", "newline.example.org", "pct.example.org"}
        assert all(m["inURL"] for m in urls["matches"])
        for name in ("Escaped", "Literal"):
            doc = next(f for f in evidence["files"] if f["path"] == f"Contents/Resources/{name}.json")
            assert {m["host"] for m in doc["matches"]} == {"real.example.org", "fallback.example.org"}, doc
            data = (new / doc["path"]).read_bytes()
            assert all(data[m["offset"]:].startswith(("https://" + m["host"]).encode()) for m in doc["matches"])
        for filename in ("EscapedAuthority.json", "LiteralAuthority.json"):
            doc = next(f for f in evidence["files"] if f["path"] == "Contents/Resources/" + filename)
            assert [(m["host"], m["inURL"]) for m in doc["matches"]] == [("login.example.org", True)]
            assert (new / doc["path"]).read_bytes()[doc["matches"][0]["offset"]:].startswith(b"https://")
        equivalent = next(f for f in evidence["files"] if f["path"].endswith("/AuthoritySpellings.json"))
        assert len(equivalent["matches"]) == 1, equivalent
        hit = equivalent["matches"][0]
        assert hit["host"] == "login.example.org" and hit["inURL"] and hit["count"] == len(values), hit
        original = (new / equivalent["path"]).read_bytes()
        literal = original[hit["offset"]:hit["offset"] + hit["byteLength"]]
        assert json.loads(b'"' + literal + b'"') == uri
        for filename in ("QuotedURL.json", "QuotedURL.txt"):
            doc = next(f for f in evidence["files"] if f["path"].endswith("/" + filename))
            assert [(m["host"], m["inURL"]) for m in doc["matches"]] == [("api.example.org", True)], doc
        for filename in ("URLFields.json", "XMLURLFields.plist", "BinaryURLFields.plist"):
            doc = next(f for f in evidence["files"] if f["path"].endswith("/" + filename))
            hosts = {m["host"]: m for m in doc["matches"] if not m.get("metadataOnly")}
            assert set(hosts) == {"service.example.org", "backup.example.org"}, (filename, hosts)
            assert hosts["service.example.org"]["inURL"] and hosts["service.example.org"]["count"] == 4
    changes = next(s for s in fetched["changedSections"] if s["title"] == "Hostname sources")
    assert all(s["title"] != "Main executable code hints" for s in fetched["changedSections"])
    assert len(changes["added"]) == 1 and "new-api.example.org" in changes["added"][0], changes
    assert all("Contents/Resources/Settings.txt" not in row for row in changes["removed"] + changes["modified"]), changes
    records = fetched["hostnameChanges"]
    shared_slice = next(r for r in records if r["host"] == "shared.example.net" and r["kind"] == "sliceChanged")
    assert shared_slice["architecture"] == "arm64" and shared_slice["sliceChange"] == "sliceDropped"
    shared = json.loads(run("inspect", saved, "fixture", "installed", "shared.example.net", component, "--arch", "arm64", "--app", old, "--json"))
    assert shared["recordedArchitectures"] == ["arm64", "x86_64"]
    assert shared["architecture"] == "arm64" and shared["sliceSHA256"] == installed_context["sliceSHA256"]
    removal = next(r for r in records if r["kind"] == "removed" and r["host"] == "arm.example.org")
    assert removal["path"] == "Contents/MacOS/Example" and removal["laterOtherFileCount"] == 1 and removal["laterScanComplete"]
    assert "still recorded in 1 other file" in removal["display"]
    assert any(r["kind"] == "newHostname" and r["host"] == "new-api.example.org" and r["path"] == "Contents/Resources/Settings.txt" for r in records)
    assert "new.example.net" not in json.dumps(fetched["incomingHostnameEvidence"])
    human = run("preview", "--fetch", "--no-color")
    assert "Contents/Resources/Settings.txt" in human and fetched["incomingArtifactSHA256"] in human
    check_inspect_example(human, ["installed", "encoded.example.org", component, "--app", str(old), "--arch", "arm64"],
                          "Slice SHA-256 · " + installed_context["sliceSHA256"])
    path_section = next(section for section in fetched["changedSections"] if section["title"] == "Hard-coded paths")
    assert set(demo_paths) <= set(path_section["removed"])
    assert "changed strings. See --json for individual paths." in human and demo_paths[0] not in human
    hostname_lines = [line for line in human.splitlines() if "Hostname sources:" in line]
    added = next(i for i, line in enumerate(hostname_lines) if "new-api.example.org" in line)
    removed = next(i for i, line in enumerate(hostname_lines) if "arm.example.org" in line and "removed from this file" in line)
    assert added < removed, hostname_lines
    # Keep the same endpoint spellings but remove their independent array boundaries.
    mirrors = Path("Contents/Resources/Mirrors.json")
    independent = ["https://first.example.org/feed?q=private.example.net", "//mirror.example.org/feed"]
    (old / mirrors).write_text(json.dumps({"mirrors": independent}))
    (new / mirrors).write_text(json.dumps({"mirrors": " ".join(independent)}))
    links = Path("Contents/Resources/Links.json")
    text_links = Path("Contents/Resources/Links.txt")
    markup = '<a href="https://manual.example.org/a">A</a><a href="https://help.example.org/b">B</a>'
    (old / links).write_text(json.dumps({"html": markup}))
    # HTML character references change the serialized bytes as well as the positions.
    reformatted = markup.replace("href=", "href = ").replace("manual.", "manual&#46;").replace("help.", "help&#x2e;")
    (new / links).write_text(json.dumps({"html": reformatted}))
    (old / text_links).write_text(markup)
    (new / text_links).write_text(reformatted.replace('"', ""))
    # Exercise the different incoming authority forms through a saved upgrade.
    endpoint = new / "Contents/Resources/Protocols.txt"
    endpoint.write_text("mqtts://user:secret@broker.newvendor.org:8883/?token=secret.example.org "
                        "telemetry.newvendor.org:443 ftp://files.newvendor.org/x sftp://drop.newvendor.org/in "
                        "%@.cdn.newvendor.org")
    # This authority ranks first, but its filename cannot fit safely in a pasted command.
    control_path = new / "Contents/Resources" / "Protocol\tlist.txt"
    control_path.write_text("https://aaa.newvendor.org/")
    archive.unlink()
    subprocess.run(["ditto", "-c", "-k", "--keepParent", new, archive], check=True)
    revised_inventory = json.loads(json.dumps(inventory))
    revised_inventory["casks"][0]["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    env["FIXTURE_CASK_INFO"] = json.dumps(revised_inventory)
    saved.write_text(run("preview", "--fetch", "--json"))
    protocol_diff = json.loads(saved.read_text())[0]["fetched"]
    check_inspect_example(run("preview", "--fetch", "--no-color"),
                          ["incoming", "broker.newvendor.org", "Contents/Resources/Protocols.txt"],
                          "Incoming artifact SHA-256 · " + protocol_diff["incomingArtifactSHA256"])
    protocol_file = next(f for f in protocol_diff["incomingHostnameEvidence"]["files"] if f["path"].endswith("/Protocols.txt"))
    assert {m["host"] for m in protocol_file["matches"]} == {
        "broker.newvendor.org", "telemetry.newvendor.org", "files.newvendor.org", "drop.newvendor.org"}
    assert next(m for m in protocol_file["matches"] if m["host"] == "telemetry.newvendor.org")["hostWithPort"]
    assert "Templated hostname outside scan scope" in protocol_file["limits"]
    assert len([r for r in protocol_diff["hostnameChanges"] if r["path"].endswith("/Protocols.txt")]) == 4
    mirror_row = next(r for r in protocol_diff["hostnameChanges"] if r["host"] == "mirror.example.org" and r["path"] == str(mirrors))
    assert mirror_row["kind"] == "earlierOnly" and not mirror_row["laterScanComplete"], mirror_row
    for side in ("installedHostnameEvidence", "incomingHostnameEvidence"):
        installed = side == "installedHostnameEvidence"
        expected = {
            "manual.example.org": b"https://manual.example.org/a" if installed else b"https://manual&#46;example.org/a",
            "help.example.org": b"https://help.example.org/b" if installed else b"https://help&#x2e;example.org/b",
        }
        for relative in (links, text_links):
            record = next(f for f in protocol_diff[side]["files"] if f["path"] == str(relative))
            assert {m["host"] for m in record["matches"]} == set(expected), record
            content = ((old if installed else new) / relative).read_bytes()
            for match in record["matches"]:
                start = match["offset"]
                assert content[start:start + match["byteLength"]] == expected[match["host"]], match
    assert not any(r["path"] in (str(links), str(text_links)) for r in protocol_diff["hostnameChanges"])
    for app in (old, new):
        (app / mirrors).unlink()
        (app / links).unlink()
        (app / text_links).unlink()
    endpoint.unlink()
    control_path.unlink()
    env["FIXTURE_CASK_INFO"] = json.dumps(inventory)
    bulk = new / "Contents/Resources/Many.txt"
    bulk.write_text("\n".join(f"https://host{i}.example.org/" for i in range(50)))
    (new / "Contents/Resources/Localizable.strings").write_text('"menu.video" = "Play";')
    (new / "Contents/Resources/app.asar").write_bytes(b"archive fixture")
    archive.unlink()
    subprocess.run(["ditto", "-c", "-k", "--keepParent", new, archive], check=True)
    mismatch = json.loads(run("preview", "--fetch", "--json"))[0]["fetched"]
    assert mismatch["status"] == "failed" and "SHA-256" in mismatch["reason"], mismatch
    changed_archive = subprocess.run([binary, *inspect_args], env=env, capture_output=True, text=True)
    assert changed_archive.returncode != 0 and "SHA-256" in changed_archive.stderr
    inventory["casks"][0]["sha256"] = "no_check"
    env["FIXTURE_CASK_INFO"] = json.dumps(inventory)
    human = run("preview", "--fetch", "--no-color")
    assert "no declared checksum" in human
    assert human.count("Hostname sources:") == 12 and "file changes" in human, human
    assert "still recorded in 1 other file in the partial later scan" in human, human
    assert "ASAR archives outside scan scope" in human and "menu.video" not in human
    verbose = run("audit", new, "--verbose")
    assert "Hostnames" in verbose and "ASAR archives outside scan scope" in verbose
    assert "explicit authority matches" in verbose and "bare candidates" in verbose and "signing/document metadata" in verbose
    assert verbose.count("  Found in file · ") == 40 and "Use --json for the full index" in verbose
    locations = [line for line in verbose.splitlines() if "Found in file ·" in line]
    assert all("URL authority" in line for line in locations), locations
    assert "--verbose for locations" not in verbose

    structured = make_app(root / "structured", 1, "")
    # The disassembler annotates these strings in the same function as getaddrinfo.
    # Inspecting the compiled binary never executes that function.
    hint_source = root / "function-hints.c"
    hint_source.write_text(r'''#include <netdb.h>
#include <stdio.h>
int main(void) {
    puts("https://service.example.org/search/\"reader.profile.net\"/end");
    puts("https://service.example.org/search/<private.example.net>/end");
    puts("https%3A%2F%2Fencoded.example.org%2Fv1");
    puts("//backup.example.org/path");
    struct addrinfo *out = 0;
    return getaddrinfo("public.example.org", "443", 0, &out);
}
''')
    subprocess.run(["xcrun", "clang", "-O0", hint_source, "-o", structured / "Contents/MacOS/Example"], check=True)
    description_file = structured / "Contents/Resources/HostDescriptions.json"
    # Include a URL inside a sentence, a list of URLs in one scalar, and a nested URL in a query.
    descriptions = {
        "Help": 'Read https://docs.example.org/search/"reader.profile.net"/guide for details',
        "Mirrors": "https://first-mirror.example.org/feed https://second-mirror.example.org/feed",
        "Redirect": "https://login.example.org/start?next=https://account.profile.net/settings",
        "Links": '<a href = "https://guide.example.org/start">Guide</a><a href = "https://faq.example.org/faq">FAQ</a>',
    }
    description_file.write_text(json.dumps(descriptions))
    structured_report = json.loads(run("audit", structured, "--json"))
    hints = next(row for row in structured_report["nearbyCodeHints"] if row["function"] == "_main")
    assert set(hints["nearbyHostnames"]) == {"service.example.org", "encoded.example.org", "backup.example.org", "public.example.org"}, hints
    evidence = structured_report["hostnameEvidence"]
    indexed = next(f for f in evidence["files"] if f["path"].endswith("/HostDescriptions.json"))
    hosts = {m["host"] for m in indexed["matches"]}
    assert hosts == {"docs.example.org", "first-mirror.example.org", "login.example.org", "guide.example.org", "faq.example.org"}, indexed
    assert "Ambiguous URL list in a structured field" in indexed["limits"], indexed
    description_bytes = description_file.read_bytes()
    for match in indexed["matches"]:
        assert match["inURL"] and description_bytes[match["offset"]:].startswith(("https://" + match["host"]).encode())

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

    # Verify gated discovery-failure exit status: failed brew info holds (exit 3),
    # while genuine empty outdated and non-app font casks still exit 0.
    def run_gated_brew(stub_source, cli_args):
        prefix = root / f"brew-gate-{abs(hash((stub_source, tuple(cli_args))))}"
        (prefix / "bin").mkdir(parents=True, exist_ok=True)
        stub = prefix / "bin/brew"
        stub.write_text("#!/usr/bin/env python3\n" + stub_source)
        stub.chmod(0o755)
        env = dict(os.environ, HOMEBREW_PREFIX=str(prefix))
        return subprocess.run([str(binary), *cli_args], env=env, capture_output=True, text=True)

    info_fail_stub = (
        "import json, sys\n"
        "if sys.argv[1] == 'outdated':\n"
        "    print(json.dumps({'formulae': [], 'casks': [{'name': 'broken-app', 'installed_versions': ['1.0'], 'current_version': '2.0'}]}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    for cli_args in (["preview", "--fetch", "--max-risk", "medium", "--json"],
                     ["upgrade", "--dry-run", "--max-risk", "medium", "--json"]):
        res = run_gated_brew(info_fail_stub, cli_args)
        assert res.returncode == 3, (cli_args, res.returncode, res.stdout, res.stderr)
        rows = json.loads(res.stdout)
        assert len(rows) == 1 and rows[0]["token"] == "broken-app" and rows[0]["gate"]["decision"] == "held", rows
        if cli_args[0] == "upgrade":
            assert rows[0].get("upgrade") == "held", rows
        else:
            assert "upgrade" not in rows[0], rows

    # Mixed discovery-held + non-app skip in human output separates them and keeps held casks out of copy-paste brew commands.
    mixed_stub = (
        "import json, sys\n"
        "if sys.argv[1] == 'outdated':\n"
        "    print(json.dumps({'formulae': [], 'casks': ["
        "{'name': 'broken-app', 'installed_versions': ['1.0'], 'current_version': '2.0'},"
        "{'name': 'font-inter', 'installed_versions': ['1.0'], 'current_version': '2.0'}]}))\n"
        "elif sys.argv[1] == 'info':\n"
        "    print(json.dumps({'casks': [{'token': 'font-inter', 'artifacts': [{'font': ['Inter.ttf']}]}]}))\n"
    )
    res = run_gated_brew(mixed_stub, ["upgrade", "--dry-run", "--max-risk", "medium", "--no-color"])
    assert res.returncode == 3, (res.returncode, res.stdout, res.stderr)
    assert "Held — couldn't inspect:" in res.stdout, res.stdout
    assert "brew upgrade --cask font-inter\n" in res.stdout, res.stdout
    brew_cmd_lines = [line for line in res.stdout.splitlines() if "brew upgrade --cask" in line]
    assert brew_cmd_lines and all("broken-app" not in line for line in brew_cmd_lines), brew_cmd_lines
    assert "Held for review, not upgraded: broken-app." in res.stdout, res.stdout
    assert "to upgrade anyway:" not in res.stdout, res.stdout

    # PTY & signal tests for `upgrade --max-risk`:
    # 1. `/dev/tty` prompt inside `brew upgrade` completes without SIGTTIN hang.
    # 2. Two-cask Ctrl-C where brew catches SIGINT and exits 130 (like brew.rb) stops before cask 2.
    # 3. Ctrl-Z suspends the shared process group and SIGCONT resumes it cleanly to exit 0.
    # 4. Direct SIGTERM to the CLI forwards to active brew child and exits 143.
    tty_app = make_app(root / "tty-mini", 1, "")
    shutil.copyfile(root / "arm64", tty_app / "Contents/MacOS/Example")
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", tty_app], check=True, capture_output=True)
    tty_zip = root / "tty-mini.zip"
    subprocess.run(["/usr/bin/ditto", "-c", "-k", "--keepParent", tty_app, tty_zip], check=True)
    tty_digest = hashlib.sha256(tty_zip.read_bytes()).hexdigest()

    def make_upgrade_stub(name, tokens, upgrade_body):
        prefix = root / f"brew-pty-{name}"
        (prefix / "bin").mkdir(parents=True, exist_ok=True)
        brew = prefix / "bin/brew"
        casks_outdated = [{"name": t, "installed_versions": ["1.0"], "current_version": "2.0"} for t in tokens]
        casks_info = [{"token": t, "version": "2.0", "sha256": tty_digest,
                       "artifacts": [{"app": [tty_app.name], "target": str(tty_app)}]} for t in tokens]
        brew.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, signal, sys, time\n"
            "args = sys.argv[1:]\n"
            f"if args[0] == 'outdated': print(json.dumps({{'formulae': [], 'casks': {casks_outdated!r}}}))\n"
            f"elif args[0] == 'info': print(json.dumps({{'casks': {casks_info!r}}}))\n"
            "elif args[0] == '--cache':\n"
            f"    for _ in args[2:]: print({str(tty_zip)!r})\n"
            "elif args[0] == 'fetch': pass\n"
            "elif args[0] == 'upgrade':\n"
            + upgrade_body
        )
        brew.chmod(0o755)
        return prefix

    def run_in_pty(prefix, on_output, timeout_s=20):
        pid, mfd = pty.fork()
        if pid == 0:
            os.environ["HOMEBREW_PREFIX"] = str(prefix)
            os.execv(str(binary), [str(binary), "upgrade", "--max-risk", "critical", "--no-color"])
        out = b""
        deadline = time.time() + timeout_s
        rc = None
        while time.time() < deadline:
            r, _, _ = select.select([mfd], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(mfd, 4096)
                    if not chunk:
                        break
                    out += chunk
                    on_output(pid, out, mfd)
                except OSError:
                    break
            wp, st = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
            if wp == pid:
                if os.WIFSTOPPED(st):
                    on_output(pid, out, mfd, stopped=True)
                else:
                    rc = os.waitstatus_to_exitcode(st)
                    break
        if rc is None:
            for _ in range(10):
                wp, st = os.waitpid(pid, os.WNOHANG)
                if wp == pid:
                    rc = os.waitstatus_to_exitcode(st)
                    break
                time.sleep(0.1)
        if rc is None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            raise AssertionError("PTY command timed out:\n" + out.decode(errors="replace"))
        os.close(mfd)
        return rc, out.decode(errors="replace")

    # 1. `/dev/tty` prompt inside brew upgrade succeeds cleanly
    st_tty = {"accepted": False, "sent": False}
    def on_tty(pid, out, mfd, stopped=False):
        if b"Upgrade mini-tty anyway?" in out and not st_tty["accepted"]:
            os.write(mfd, b"y\n"); st_tty["accepted"] = True
        if b"PASSWORD_PROMPT:" in out and not st_tty["sent"]:
            os.write(mfd, b"ok-pass\n"); st_tty["sent"] = True
    p_tty = make_upgrade_stub("tty", ["mini-tty"],
        "    print('PASSWORD_PROMPT:', flush=True)\n"
        "    with open('/dev/tty', 'r') as tty: line = tty.readline().strip()\n"
        "    print(f'GOT_TTY:{line}', flush=True)\n")
    rc, txt = run_in_pty(p_tty, on_tty)
    assert rc == 0 and "GOT_TTY:ok-pass" in txt, (rc, txt)

    # 2. Two-cask Ctrl-C with brew catching SIGINT and calling exit(130) must not install cask 2
    ran_log = root / "pty-ctrlc-ran.txt"
    st_c = {"y_count": 0, "ctrlc": False}
    def on_ctrlc(pid, out, mfd, stopped=False):
        prompts = out.count(b"anyway? [y/N]")
        while st_c["y_count"] < prompts:
            os.write(mfd, b"y\n"); st_c["y_count"] += 1
        if b"RUNNING:cask-one" in out and not st_c["ctrlc"]:
            time.sleep(0.15)
            os.write(mfd, b"\x03"); st_c["ctrlc"] = True
    p_ctrlc = make_upgrade_stub("ctrlc", ["cask-one", "cask-two"],
        "    tok = args[-1]\n"
        f"    open({str(ran_log)!r}, 'a').write(tok + '\\n')\n"
        "    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))\n"
        "    print(f'RUNNING:{tok}', flush=True)\n"
        "    time.sleep(5)\n")
    rc, txt = run_in_pty(p_ctrlc, on_ctrlc)
    assert rc == 130, (rc, txt)
    assert ran_log.read_text().splitlines() == ["cask-one"], ran_log.read_text()

    # 3. Ctrl-Z suspends both parent & child in a real job-control session and SIGCONT resumes cleanly
    p_ctrlz = make_upgrade_stub("ctrlz", ["mini-z"],
        "    print('SLEEP_Z', flush=True)\n"
        "    time.sleep(0.8)\n"
        "    print('DONE_Z', flush=True)\n")
    # Run inside a non-orphaned foreground process group (like zsh/bash does) so
    # the kernel delivers keyboard SIGTSTP instead of suppressing it for a session leader.
    job_wrapper = (
        "import os, signal, sys\n"
        "signal.signal(signal.SIGTTOU, signal.SIG_IGN)\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    os.setpgid(0, 0)\n"
        f"    os.execv({str(binary)!r}, [{str(binary)!r}, 'upgrade', '--max-risk', 'critical', '--no-color'])\n"
        "os.setpgid(pid, pid)\n"
        "os.tcsetpgrp(0, pid)\n"
        "stopped = False\n"
        "while True:\n"
        "    _, st = os.waitpid(pid, os.WUNTRACED)\n"
        "    if os.WIFSTOPPED(st):\n"
        "        stopped = True\n"
        "        print('JOB_STOPPED', flush=True)\n"
        "        os.killpg(pid, signal.SIGCONT)\n"
        "        continue\n"
        "    os.tcsetpgrp(0, os.getpgrp())\n"
        "    rc = os.waitstatus_to_exitcode(st)\n"
        "    sys.exit(0 if (stopped and rc == 0) else (rc or 99))\n"
    )
    z_pid, z_mfd = pty.fork()
    if z_pid == 0:
        os.environ["HOMEBREW_PREFIX"] = str(p_ctrlz)
        os.execv(sys.executable, [sys.executable, "-c", job_wrapper])
    z_out = b""
    z_state = {"accepted": False, "sent_z": False}
    z_deadline = time.time() + 20
    z_rc = None
    while time.time() < z_deadline:
        r, _, _ = select.select([z_mfd], [], [], 0.1)
        if r:
            try:
                chunk = os.read(z_mfd, 4096)
                if not chunk:
                    break
                z_out += chunk
                if b"Upgrade mini-z anyway?" in z_out and not z_state["accepted"]:
                    os.write(z_mfd, b"y\n"); z_state["accepted"] = True
                if b"SLEEP_Z" in z_out and not z_state["sent_z"]:
                    time.sleep(0.15)
                    os.write(z_mfd, b"\x1a"); z_state["sent_z"] = True
            except OSError:
                break
        wp, st = os.waitpid(z_pid, os.WNOHANG)
        if wp == z_pid:
            z_rc = os.waitstatus_to_exitcode(st)
            break
    if z_rc is None:
        for _ in range(10):
            wp, st = os.waitpid(z_pid, os.WNOHANG)
            if wp == z_pid:
                z_rc = os.waitstatus_to_exitcode(st)
                break
            time.sleep(0.1)
    if z_rc is None:
        os.kill(z_pid, signal.SIGKILL)
        os.waitpid(z_pid, 0)
        raise AssertionError("Ctrl-Z PTY test timed out:\n" + z_out.decode(errors="replace"))
    os.close(z_mfd)
    z_txt = z_out.decode(errors="replace")
    assert z_rc == 0 and "JOB_STOPPED" in z_txt and "DONE_Z" in z_txt, (z_rc, z_txt)

    # 4. Direct SIGTERM to the CLI forwards to active brew child and exits 143
    term_marker = root / "sigterm-survived.txt"
    p_term = make_upgrade_stub("term", ["mini-term"],
        "    print('TERM_STARTED', flush=True)\n"
        "    time.sleep(5)\n"
        f"    open({str(term_marker)!r}, 'w').write('orphan')\n")
    st_t = {"accepted": False, "termed": False}
    def on_term(pid, out, mfd, stopped=False):
        if b"Upgrade mini-term anyway?" in out and not st_t["accepted"]:
            os.write(mfd, b"y\n"); st_t["accepted"] = True
        if b"TERM_STARTED" in out and not st_t["termed"]:
            time.sleep(0.15)
            os.kill(pid, signal.SIGTERM); st_t["termed"] = True
    rc, txt = run_in_pty(p_term, on_term)
    time.sleep(0.4)
    assert rc == 143 and not term_marker.exists(), (rc, txt, term_marker.exists())

    empty_stub = "import json\nprint(json.dumps({'formulae': [], 'casks': []}))\n"
    res = run_gated_brew(empty_stub, ["preview", "--fetch", "--max-risk", "medium", "--json"])
    assert res.returncode == 0 and json.loads(res.stdout) == [], (res.returncode, res.stdout, res.stderr)

    font_stub = (
        "import json, sys\n"
        "if sys.argv[1] == 'outdated':\n"
        "    print(json.dumps({'formulae': [], 'casks': [{'name': 'font-inter', 'installed_versions': ['1.0'], 'current_version': '2.0'}]}))\n"
        "elif sys.argv[1] == 'info':\n"
        "    print(json.dumps({'casks': [{'token': 'font-inter', 'artifacts': [{'font': ['Inter.ttf']}]}]}))\n"
    )
    res = run_gated_brew(font_stub, ["preview", "--fetch", "--max-risk", "medium", "--json"])
    assert res.returncode == 0 and "gate" not in json.loads(res.stdout)[0], (res.returncode, res.stdout, res.stderr)

    # Malformed outdated JSON ({} or missing name) must fail non-zero rather than exit 0.
    for bad_outdated in ("print('{}')\n", "import json\nprint(json.dumps({'casks': [{'name': 'ok'}, {}]}))\n"):
        res = run_gated_brew(bad_outdated, ["preview", "--fetch", "--max-risk", "medium", "--json"])
        assert res.returncode != 0, (bad_outdated, res.returncode, res.stdout, res.stderr)

    # Opaque installer-stanza casks must be held (exit 3) under --max-risk.
    installer_stub = (
        "import json, sys\n"
        "if sys.argv[1] == 'outdated':\n"
        "    print(json.dumps({'formulae': [], 'casks': [{'name': 'opaque-installer', 'installed_versions': ['1.0'], 'current_version': '2.0'}]}))\n"
        "elif sys.argv[1] == 'info':\n"
        "    print(json.dumps({'casks': [{'token': 'opaque-installer', 'artifacts': [{'installer': [{'manual': 'Install.app'}]}]}]}))\n"
    )
    res = run_gated_brew(installer_stub, ["preview", "--fetch", "--max-risk", "medium", "--json"])
    assert res.returncode == 3, (res.returncode, res.stdout, res.stderr)
    rows = json.loads(res.stdout)
    assert len(rows) == 1 and rows[0]["token"] == "opaque-installer" and rows[0]["gate"]["decision"] == "held", rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--upgrade-cache-only", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(args.binary.resolve(), Path(directory), cache_only=args.upgrade_cache_only)
        print("CLI upgrade cache fixture passed" if args.upgrade_cache_only else "CLI evidence fixture passed")
