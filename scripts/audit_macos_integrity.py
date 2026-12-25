#!/usr/bin/env python3
"""Offline macOS Electron Mach-O Fuse, CVE-2026-70597 & Info.plist ElectronAsarIntegrity audit.

Downloads official macOS .zip release archives from GitHub Releases, records SHA-256,
extracts strictly offline (NEVER executes any binary), runs `asar-census scan`,
independently parses Contents/Info.plist with stdlib plistlib (XML & binary bplist00),
checks whether ElectronAsarIntegrity matches app.asar's header SHA-256, and deletes
each archive immediately.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_scorecard_site import fuse_grade, precedes_cve_2026_70597  # noqa: E402

MACOS_REPOS = [
    "bitwarden/clients",
    "trezor/trezor-suite",
    "toeverything/AFFiNE",
    "triliumnext/Trilium",
    "RocketChat/Rocket.Chat.Electron",
    "mattermost/desktop",
    "usebruno/bruno",
    "laurent22/joplin",
    "logseq/logseq",
    "VSCodium/vscodium",
    "Eugeny/tabby",
    "beekeeper-studio/beekeeper-studio",
    "dbgate/dbgate",
    "mongodb-js/compass",
    "electron/fiddle",
    "vercel/hyper",
    "sindresorhus/caprine",
    "standardnotes/app",
    "streetwriters/notesnook",
    "session-foundation/session-desktop",
    "httpie/desktop",
    "wulkano/kap",
    "Heroic-Games-Launcher/HeroicGamesLauncher",
    "CherryHQ/cherry-studio",
    "balena-io/etcher",
    "ferdium/ferdium-app",
    "marktext/marktext",
    "gitify-app/gitify",
    "ytmdesktop/ytmdesktop",
]


def discover_macos_zip(repo: str) -> dict | None:
    try:
        out = subprocess.check_output(
            ["gh", "api", f"repos/{repo}/releases/latest"],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        rel = json.loads(out)
    except Exception:
        return None
    cands = []
    for a in rel.get("assets") or []:
        nm = a.get("name") or ""
        low = nm.lower()
        sz = int(a.get("size") or 0)
        if not low.endswith(".zip"):
            continue
        if not any(k in low for k in ("mac", "darwin", "osx")):
            continue
        if any(b in low for b in ("blockmap", "debug", "symbol", "inso-", "reh-", "updater", "chromedriver")):
            continue
        if sz < 35_000_000 or sz > 420_000_000:
            continue
        prio = 0 if ("arm64" not in low and "aarch64" not in low) else 1
        cands.append((prio, sz, nm, a.get("browser_download_url")))
    if not cands:
        return None
    cands.sort()
    _, sz, nm, url = cands[0]
    return {
        "repo": repo,
        "tag": rel.get("tag_name") or "",
        "publishedAt": (rel.get("published_at") or "")[:10],
        "asset": nm,
        "sizeMB": round(sz / 1e6, 1),
        "url": url,
    }


def download_sha256(url: str, dst: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "h4-labs-asar-census/0.3"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=300) as resp, open(dst, "wb") as fh:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            fh.write(chunk)
    return h.hexdigest()


def safe_unzip(src: str, dst: str) -> None:
    base = os.path.abspath(dst) + os.sep
    with zipfile.ZipFile(src, "r") as zf:
        for info in zf.infolist():
            # Skip macOS symlinks (external_attr >> 16 top nibble == 0xA000) to avoid symlink escape.
            mode = info.external_attr >> 16
            if (mode & 0o170000) == 0o120000:
                continue
            target = os.path.abspath(os.path.join(dst, info.filename))
            if not target.startswith(base) and target != os.path.abspath(dst):
                continue
            zf.extract(info, dst)


def find_top_app_bundle(root: str) -> str | None:
    best = None
    best_depth = 999
    for dirpath, dirnames, _ in os.walk(root):
        if "/Contents/Frameworks/" in dirpath.replace("\\", "/"):
            dirnames[:] = []
            continue
        for d in list(dirnames):
            if d.endswith(".app"):
                cand = os.path.join(dirpath, d)
                if os.path.isfile(os.path.join(cand, "Contents", "Info.plist")):
                    depth = cand.count(os.sep)
                    if depth < best_depth:
                        best_depth = depth
                        best = cand
                    dirnames.remove(d)
    return best


def inspect_plist(app_dir: str) -> dict:
    plist_path = os.path.join(app_dir, "Contents", "Info.plist")
    if not os.path.isfile(plist_path):
        return {"exists": False, "format": "", "hasKey": False, "declaredHash": "", "algorithm": ""}
    raw = open(plist_path, "rb").read()
    fmt = "bplist" if raw.startswith(b"bplist00") else "xml"
    try:
        data = plistlib.loads(raw)
    except Exception as exc:
        return {"exists": True, "format": fmt, "hasKey": False, "declaredHash": "", "algorithm": "", "error": str(exc)[:120]}
    integ = data.get("ElectronAsarIntegrity")
    if not isinstance(integ, dict):
        return {"exists": True, "format": fmt, "hasKey": False, "declaredHash": "", "algorithm": ""}
    entry = integ.get("Resources/app.asar")
    if isinstance(entry, dict):
        return {
            "exists": True,
            "format": fmt,
            "hasKey": True,
            "entryKey": "Resources/app.asar",
            "declaredHash": str(entry.get("hash") or "").lower(),
            "algorithm": str(entry.get("algorithm") or ""),
        }
    keys = sorted(str(k) for k in integ.keys())
    return {
        "exists": True,
        "format": fmt,
        "hasKey": True,
        "entryKey": ",".join(keys),
        "declaredHash": "",
        "algorithm": "",
    }


def write_macos_md(payload: dict, out_md: str) -> None:
    results = payload.get("results") or []
    n = len(results)
    cve_n = sum(1 for r in results if r["cve202670597Affected"])
    asar_int_app = [r for r in results if r["fuses"]["EnableEmbeddedAsarIntegrityValidation"] in ("ENABLED", "DISABLED")]
    asar_int_on = [r for r in asar_int_app if r["fuses"]["EnableEmbeddedAsarIntegrityValidation"] == "ENABLED"]
    only_asar_app = [r for r in results if r["fuses"]["OnlyLoadAppFromAsar"] in ("ENABLED", "DISABLED")]
    only_asar_on = [r for r in only_asar_app if r["fuses"]["OnlyLoadAppFromAsar"] == "ENABLED"]
    rn_on = sum(1 for r in results if r["fuses"]["RunAsNode"] == "ENABLED")
    plist_has = sum(1 for r in asar_int_on if r["plist"].get("hasKey") and r["plist"].get("entryKey", "Resources/app.asar") == "Resources/app.asar")
    plist_match = sum(1 for r in asar_int_on if r["plistHashMatchesAsar"] is True)
    plist_mismatch = [r["repo"] for r in asar_int_on if r["plistHashMatchesAsar"] is False]
    bplist_n = sum(1 for r in results if r["plist"].get("format") == "bplist")
    diffs = [r for r in results if r["linuxFuseDiff"]]
    a_plus = sum(1 for r in results if r["grade"] == "A+")

    def pct(a: int, b: int) -> str:
        return f"{(100.0*a/b):.1f}%" if b else "0.0%"

    lines = [
        f"# macOS Electron Mach-O Fuse, `CVE-2026-70597` & `Info.plist` Integrity Audit ({n} Apps)",
        "",
        f"Offline audit of **{n} official macOS `.zip` release bundles** executed on **`{payload['generatedAt'][:10]}`** with `asar-census` and Python `plistlib` (zero downloaded binaries executed; every archive SHA-256 hashed and deleted immediately after scanning). This dataset directly evaluates macOS-enforced Electron Fuse v1 settings and `Contents/Info.plist` `ElectronAsarIntegrity` SHA-256 header digests.",
        "",
        "## Aggregate Findings",
        "",
        "| Check | Count / Applicable | Share |",
        "|---|---:|---:|",
        f"| `RunAsNode` **ENABLED** | {rn_on} / {n} | {pct(rn_on, n)} |",
        f"| `EnableEmbeddedAsarIntegrityValidation` **ENABLED** | {len(asar_int_on)} / {len(asar_int_app)} | {pct(len(asar_int_on), len(asar_int_app))} |",
        f"| `OnlyLoadAppFromAsar` **ENABLED** | {len(only_asar_on)} / {len(only_asar_app)} | {pct(len(only_asar_on), len(only_asar_app))} |",
        f"| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (**`CVE-2026-70597` affected**) | {cve_n} / {n} | {pct(cve_n, n)} |",
        f"| `Info.plist` uses binary `bplist00` format | {bplist_n} / {n} | {pct(bplist_n, n)} |",
        f"| `Info.plist` has `ElectronAsarIntegrity` (among integrity-enabled apps) | {plist_has} / {len(asar_int_on)} | {pct(plist_has, len(asar_int_on))} |",
        f"| `ElectronAsarIntegrity` hash matches `app.asar` header SHA-256 | {plist_match} / {len(asar_int_on)} | {pct(plist_match, len(asar_int_on))} |",
        f"| macOS vs Linux Fuse v1 mismatch (when Linux build also audited) | {len(diffs)} | — |",
        f"| Grade `A+` (exec/debug off + ASAR integrity + cookie enc + patched Electron) | {a_plus} / {n} | {pct(a_plus, n)} |",
        "",
        "## Per-App macOS Matrix",
        "",
        "| Repository | Grade | Electron | `CVE-2026-70597` | `RunAsNode` | `AsarInt` | `OnlyAsar` | `Info.plist` | Hash Match | `ASAR-009` | Linux Parity Diff |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in sorted(results, key=lambda x: x["repo"].lower()):
        pinfo = r["plist"]
        ek = str(pinfo.get("entryKey") or "")
        if not pinfo.get("hasKey"):
            pl_lbl = "no-key"
        elif ek == "Resources/app.asar" or not ek:
            pl_lbl = "key"
        else:
            short_ek = ek.replace("Resources/", "")
            pl_lbl = f"`{short_ek}` only"
        pl = f"`{pinfo.get('format','?')}` ({pl_lbl})"
        hm = "YES" if r["plistHashMatchesAsar"] is True else ("NO" if r["plistHashMatchesAsar"] is False else "—")
        cve_s = "**YES**" if r["cve202670597Affected"] else "no"
        ld = f"`{r['linuxFuseDiff']}`" if r["linuxFuseDiff"] else "—"
        lines.append(
            f"| [`{r['repo']}`](https://github.com/{r['repo']}) | **`{r['grade']}`** | `{r['electronVersion']}` | {cve_s} "
            f"| {r['fuses']['RunAsNode']} | {r['fuses']['EnableEmbeddedAsarIntegrityValidation']} | {r['fuses']['OnlyLoadAppFromAsar']} "
            f"| {pl} | {hm} | {len(r['asar009'])} | {ld} |"
        )
    if plist_mismatch:
        lines.extend(["", f"**Mismatched `ElectronAsarIntegrity` hashes:** {', '.join(f'`{x}`' for x in plist_mismatch)}"])

    notes = []
    for r in sorted(results, key=lambda x: x["repo"].lower()):
        if r.get("linuxFuseDiff"):
            notes.append(
                f"- **`{r['repo']} {r['tag']}`** differs between Linux and macOS (`{r['linuxFuseDiff']}`): macOS sets "
                f"`EnableEmbeddedAsarIntegrityValidation={r['fuses']['EnableEmbeddedAsarIntegrityValidation']}`, "
                f"`OnlyLoadAppFromAsar={r['fuses']['OnlyLoadAppFromAsar']}` (grade `{r['grade']}`). "
                "Linux-only Electron audits undercount macOS-enforced hardening."
            )
        ek = str((r.get("plist") or {}).get("entryKey") or "")
        if ek and ek != "Resources/app.asar":
            notes.append(
                f"- **`{r['repo']} {r['tag']}`** ships `ElectronAsarIntegrity` containing only `{ek}` rather than `Resources/app.asar` "
                f"(`EnableEmbeddedAsarIntegrityValidation={r['fuses']['EnableEmbeddedAsarIntegrityValidation']}`)."
            )
        if not r.get("asarHeaderSha256") and r.get("plistHashMatchesAsar") is None:
            notes.append(
                f"- **`{r['repo']} {r['tag']}`** ships an unpacked `Resources/app/` tree rather than `app.asar` (`Hash Match: —`)."
            )
    if notes:
        lines.extend(["", "## Notes", "", *notes])

    lines.extend([
        "",
        "## Reproduce",
        "",
        "```bash",
        "go build -o /tmp/asar-census ./cmd/asar-census",
        "python3 scripts/audit_macos_integrity.py --bin /tmp/asar-census",
        "```",
        "",
    ])
    with open(out_md, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="")
    ap.add_argument("--rebuild-md-only", action="store_true")
    ap.add_argument("--merge-existing", action="store_true", help="Keep already-audited repos in --out-json and append new ones")
    ap.add_argument("--extra-repos", default="", help="Comma-separated repo list to audit instead of MACOS_REPOS")
    ap.add_argument("--out-json", default="docs/macos_integrity_2026-12.json")
    ap.add_argument("--out-md", default="docs/macos-integrity-2026-12.md")
    ap.add_argument("--scorecard", default="docs/electron_scorecard_2026-12-23.json")
    args = ap.parse_args()

    if args.rebuild_md_only:
        payload = json.load(open(args.out_json, "r", encoding="utf-8"))
        write_macos_md(payload, args.out_md)
        print(f"rebuilt {args.out_md} from {args.out_json} ({len(payload.get('results') or [])} apps)")
        return 0
    if not args.bin:
        ap.error("--bin is required unless --rebuild-md-only is set")

    linux_ref = {}
    if os.path.isfile(args.scorecard):
        sc = json.load(open(args.scorecard, encoding="utf-8"))
        for r in sc.get("results") or []:
            if r.get("platform") == "linux":
                linux_ref[r["repo"].lower()] = r

    results = []
    skipped = []
    existing_set = set()
    if args.merge_existing and os.path.isfile(args.out_json):
        old = json.load(open(args.out_json, "r", encoding="utf-8"))
        results = list(old.get("results") or [])
        skipped = list(old.get("skipped") or [])
        existing_set = {r["repo"].lower() for r in results}

    target_repos = [x.strip() for x in args.extra_repos.split(",") if x.strip()] if args.extra_repos else MACOS_REPOS
    target_repos = [r for r in target_repos if r.lower() not in existing_set]
    for idx, repo in enumerate(target_repos, 1):
        meta = discover_macos_zip(repo)
        if not meta:
            skipped.append({"repo": repo, "reason": "no matching macOS .zip release"})
            continue
        print(f"[{idx}/{len(target_repos)}] {repo} {meta['tag']} ({meta['asset']}, {meta['sizeMB']} MB)...", flush=True)
        with tempfile.TemporaryDirectory(prefix="asar_mac_") as tmp:
            arc = os.path.join(tmp, meta["asset"])
            ext = os.path.join(tmp, "ext")
            os.makedirs(ext, exist_ok=True)
            try:
                sha = download_sha256(meta["url"], arc)
                safe_unzip(arc, ext)
                os.remove(arc)
                app_dir = find_top_app_bundle(ext) or ext
                plist = inspect_plist(app_dir)
                proc = subprocess.run(
                    [args.bin, "scan", "--format", "json", app_dir],
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                if not proc.stdout.strip():
                    skipped.append({"repo": repo, "reason": "empty asar-census stdout"})
                    print(f"  SKIP {repo}: empty stdout", flush=True)
                    continue
                scan = json.loads(proc.stdout)
                fuses_obj = scan.get("fuses") or {}
                by_name = fuses_obj.get("byName") or {}
                if not fuses_obj.get("found"):
                    skipped.append({"repo": repo, "reason": "no Electron fuse wire decoded"})
                    print(f"  SKIP {repo}: no fuse wire", flush=True)
                    continue
                asar_hdr = str(scan.get("asarHeaderSha256") or scan.get("asarHdrSha256") or "").lower()
                asar009 = [
                    {
                        "severity": fd.get("severity"),
                        "title": fd.get("title"),
                        "detail": fd.get("detail"),
                    }
                    for fd in (scan.get("findings") or [])
                    if fd.get("ruleId") == "ASAR-009"
                ]
                hash_match = None
                if plist.get("declaredHash") and asar_hdr:
                    hash_match = plist["declaredHash"] == asar_hdr
                ver = fuses_obj.get("electronVersion") or ""
                cve_vuln = precedes_cve_2026_70597(ver)
                grade = fuse_grade(by_name, ver, "macos")
                parity_diff = ""
                lr = linux_ref.get(repo.lower())
                if lr:
                    lf = lr.get("fuses") or {}
                    diffs = [
                        k for k in ("RunAsNode", "EnableNodeOptionsEnvironmentVariable", "EnableNodeCliInspectArguments", "EnableEmbeddedAsarIntegrityValidation", "OnlyLoadAppFromAsar", "EnableCookieEncryption")
                        if by_name.get(k, "") != lf.get(k, "")
                    ]
                    parity_diff = ",".join(diffs)
                row = {
                    "repo": repo,
                    "tag": meta["tag"],
                    "publishedAt": meta["publishedAt"],
                    "asset": meta["asset"],
                    "sizeMB": meta["sizeMB"],
                    "sha256": sha,
                    "electronVersion": ver,
                    "cve202670597Affected": cve_vuln,
                    "grade": grade,
                    "fuses": {
                        "RunAsNode": by_name.get("RunAsNode", "N/A"),
                        "EnableNodeOptionsEnvironmentVariable": by_name.get("EnableNodeOptionsEnvironmentVariable", "N/A"),
                        "EnableNodeCliInspectArguments": by_name.get("EnableNodeCliInspectArguments", "N/A"),
                        "EnableEmbeddedAsarIntegrityValidation": by_name.get("EnableEmbeddedAsarIntegrityValidation", "N/A"),
                        "OnlyLoadAppFromAsar": by_name.get("OnlyLoadAppFromAsar", "N/A"),
                        "EnableCookieEncryption": by_name.get("EnableCookieEncryption", "N/A"),
                        "GrantFileProtocolExtraPrivileges": by_name.get("GrantFileProtocolExtraPrivileges", "N/A"),
                    },
                    "plist": plist,
                    "asarHeaderSha256": asar_hdr,
                    "plistHashMatchesAsar": hash_match,
                    "asar009": asar009,
                    "linuxFuseDiff": parity_diff,
                }
                results.append(row)
                print(
                    f"  OK e={ver or '?'} cve={cve_vuln} AsarInt={row['fuses']['EnableEmbeddedAsarIntegrityValidation']} "
                    f"OnlyAsar={row['fuses']['OnlyLoadAppFromAsar']} plist={plist['format']}:has={plist['hasKey']} match={hash_match} "
                    f"asar009={len(asar009)} linuxDiff={parity_diff or 'none'}",
                    flush=True,
                )
            except Exception as exc:
                skipped.append({"repo": repo, "reason": str(exc)[:180]})
                print(f"  SKIP {repo}: {exc}", flush=True)

    payload = {
        "generatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "appsAudited": len(results),
        "results": results,
        "skipped": skipped,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out_json)), exist_ok=True)
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")

    write_macos_md(payload, args.out_md)
    print(f"\nDONE: audited {len(results)} macOS Electron bundles -> {args.out_json} and {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
