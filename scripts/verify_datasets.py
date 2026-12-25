#!/usr/bin/env python3
"""Verify cross-dataset integrity, SHA-256 overlap, and combined 3-OS pass rate offline."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_repo_map(name: str, data: dict, expected_n: int, errors: list[str]) -> dict[str, dict]:
    rows = data.get("results") or []
    declared = data.get("appsAudited")
    if declared != len(rows):
        errors.append(f"{name}: appsAudited={declared} != len(results)={len(rows)}")
    if len(rows) != expected_n:
        errors.append(f"{name}: len(results)={len(rows)} != expected {expected_n}")
    by_repo: dict[str, dict] = {}
    for r in rows:
        repo = r.get("repo", "")
        if not repo:
            errors.append(f"{name}: row missing repo field")
            continue
        if repo in by_repo:
            errors.append(f"{name}: duplicate repo {repo}")
        by_repo[repo] = r
        sha = r.get("sha256")
        if sha is not None and not HEX64.match(sha):
            errors.append(f"{name}:{repo}: invalid sha256 {sha!r}")
    return by_repo


def verify(docs_dir: str, site_dir: str) -> tuple[list[str], dict]:
    errors: list[str] = []

    sc_name = "electron_scorecard_2026-12-23.json"
    csv_name = "electron_scorecard_2026-12-23.csv"
    mac_name = "macos_integrity_2026-12.json"
    par_name = "parity_3os_2026-12.json"
    cs_name = "macos_codesign_2026-12.json"
    win_name = "win_authenticode_2026-12.json"

    sc = load_json(os.path.join(docs_dir, sc_name))
    mac = load_json(os.path.join(docs_dir, mac_name))
    par = load_json(os.path.join(docs_dir, par_name))
    cs = load_json(os.path.join(docs_dir, cs_name))
    win = load_json(os.path.join(docs_dir, win_name))

    sc_map = verify_repo_map(sc_name, sc, 133, errors)
    mac_map = verify_repo_map(mac_name, mac, 46, errors)
    par_map = verify_repo_map(par_name, par, 44, errors)
    cs_map = verify_repo_map(cs_name, cs, 46, errors)
    win_map = verify_repo_map(win_name, win, 44, errors)

    # 1. Verify macOS codesign vs macOS integrity SHA-256 and tag alignment.
    if set(cs_map) != set(mac_map):
        errors.append(f"repo mismatch cs vs mac: only_cs={sorted(set(cs_map)-set(mac_map))} only_mac={sorted(set(mac_map)-set(cs_map))}")
    cs_sha_ok = 0
    for repo, cr in cs_map.items():
        mr = mac_map.get(repo)
        if not mr:
            continue
        if cr.get("tag") != mr.get("tag"):
            errors.append(f"cs/mac tag mismatch {repo}: {cr.get('tag')} != {mr.get('tag')}")
        if cr.get("sha256") != mr.get("sha256"):
            errors.append(f"cs/mac sha256 mismatch {repo}: {cr.get('sha256')} != {mr.get('sha256')}")
        elif not cr.get("matchesIntegrityAuditSha256"):
            errors.append(f"cs {repo}: matchesIntegrityAuditSha256 is not true")
        else:
            cs_sha_ok += 1

    # 2. Verify Windows Authenticode vs 3-OS parity Windows SHA-256 and tag alignment.
    if set(win_map) != set(par_map):
        errors.append(f"repo mismatch win vs parity: only_win={sorted(set(win_map)-set(par_map))} only_par={sorted(set(par_map)-set(win_map))}")
    win_sha_ok = 0
    for repo, wr in win_map.items():
        pr = par_map.get(repo)
        if not pr:
            continue
        pw = pr.get("windows") or {}
        if wr.get("winTag") != pw.get("tag"):
            errors.append(f"win/parity tag mismatch {repo}: {wr.get('winTag')} != {pw.get('tag')}")
        if wr.get("sha256") != pw.get("sha256"):
            errors.append(f"win/parity sha256 mismatch {repo}: {wr.get('sha256')} != {pw.get('sha256')}")
        elif not wr.get("matchesParitySha256"):
            errors.append(f"win {repo}: matchesParitySha256 is not true")
        else:
            win_sha_ok += 1

    # 3. Verify 3-OS parity macOS entries align with macOS integrity dataset.
    par_mac_ok = 0
    for repo, pr in par_map.items():
        mr = mac_map.get(repo)
        if not mr:
            errors.append(f"parity {repo}: missing from macos_integrity dataset")
            continue
        pm = pr.get("macos") or {}
        if pm.get("tag") != mr.get("tag"):
            errors.append(f"parity/mac tag mismatch {repo}: {pm.get('tag')} != {mr.get('tag')}")
        elif pm.get("sha256") != mr.get("sha256"):
            errors.append(f"parity/mac sha256 mismatch {repo}: {pm.get('sha256')} != {mr.get('sha256')}")
        else:
            par_mac_ok += 1

    # 4. Verify scorecard CSV mirrors scorecard JSON.
    csv_path = os.path.join(docs_dir, csv_name)
    csv_rows = 0
    if not os.path.isfile(csv_path):
        errors.append(f"missing {csv_path}")
    else:
        with open(csv_path, "r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                csv_rows += 1
                repo = row.get("repo", "")
                sr = sc_map.get(repo)
                if not sr:
                    errors.append(f"csv extra repo {repo}")
                elif row.get("sha256") != sr.get("sha256"):
                    errors.append(f"csv/json sha256 mismatch {repo}")
        if csv_rows != len(sc_map):
            errors.append(f"csv row count {csv_rows} != json count {len(sc_map)}")

    # 5. Verify docs/site copies byte-match docs/ sources.
    site_copies_ok = 0
    for fn in (sc_name, csv_name, mac_name, par_name, cs_name, win_name):
        src = os.path.join(docs_dir, fn)
        dst = os.path.join(site_dir, fn)
        if not os.path.isfile(dst):
            errors.append(f"site copy missing: {dst}")
        elif file_sha256(src) != file_sha256(dst):
            errors.append(f"site copy stale/differs from docs/: {fn}")
        else:
            site_copies_ok += 1

    # 5b. Assert zero entitlementParseError entries and consistent helper HR logic across macOS codesign dataset.
    ent_parse_errors = 0
    for repo, cr in cs_map.items():
        cm = cr.get("main") or {}
        for sl in cm.get("slices") or []:
            if sl.get("entitlementParseError"):
                ent_parse_errors += 1
                errors.append(f"cs {repo}: main entitlementParseError={sl.get('entitlementParseError')}")
        for h in cr.get("helpers") or []:
            for sl in h.get("slices") or []:
                if sl.get("entitlementParseError"):
                    ent_parse_errors += 1
                    errors.append(f"cs {repo}: helper {h.get('name')} entitlementParseError={sl.get('entitlementParseError')}")
        if cr.get("anyHelperMissingHardenedRuntime") and not cm.get("hardenedRuntimeAll"):
            errors.append(f"cs {repo}: anyHelperMissingHardenedRuntime=True despite main hardenedRuntimeAll=False")

    # 5c. Verify docs/site/index.html contains the scoped main-table chip selector.
    site_html = os.path.join(site_dir, "index.html")
    if not os.path.isfile(site_html):
        errors.append(f"missing {site_html}")
    elif '.controls button.chip[data-filter]' not in open(site_html, "r", encoding="utf-8").read():
        errors.append("docs/site/index.html missing scoped .controls button.chip[data-filter] selector")

    # 6. Independently recompute Combined 3-OS Pass Rate and single-gap near-misses.
    passed: list[str] = []
    near_miss: list[tuple[str, str]] = []
    sha1_only_win = 0
    dual_signed_win = 0
    for repo in sorted(par_map, key=str.lower):
        p = par_map[repo]
        c = cs_map.get(repo)
        w = win_map.get(repo)
        m = mac_map.get(repo)
        if not (c and w and m):
            errors.append(f"combined intersection missing dataset row for {repo}")
            continue
        ap = w.get("appPE") or {}
        if ap.get("hasSha1") and ap.get("hasNestedSig"):
            dual_signed_win += 1
        elif ap.get("signed") and ap.get("digestAlgs") == ["sha1"] and not ap.get("hasNestedSig"):
            sha1_only_win += 1
        dig = "sha1+nested" if (ap.get("hasSha1") and ap.get("hasNestedSig")) else ",".join(ap.get("digestAlgs") or [])
        lf = (p.get("linux") or {}).get("fuses") or {}
        mg = (p.get("macos") or {}).get("grade", "?")
        wg = (p.get("windows") or {}).get("grade", "?")
        cm = c.get("main") or {}
        fails: list[str] = []
        if mg not in ("A+", "A") or wg not in ("A+", "A"):
            fails.append("mac/win fuses")
        if lf.get("RunAsNode") != "DISABLED" or lf.get("OnlyLoadAppFromAsar") != "ENABLED":
            fails.append("linux fuses")
        if m.get("cve202670597Affected"):
            fails.append("macOS CVE-2026-70597")
        if (m.get("fuses") or {}).get("EnableEmbeddedAsarIntegrityValidation") == "ENABLED" and m.get("plistHashMatchesAsar") is not True:
            fails.append("Info.plist hash")
        if not cm.get("signedAll") or cm.get("adhocAny") or not cm.get("hardenedRuntimeAll"):
            fails.append("macOS DevID/HR")
        if cm.get("injectionEntitlements"):
            fails.append("main inj ents")
        if c.get("helperExtraInjectionEntitlements") or c.get("anyHelperMissingHardenedRuntime"):
            fails.append("helper ents/HR")
        if not ap.get("signed") or not ap.get("hasTimestamp") or dig == "sha1":
            fails.append("Win Authenticode")
        if not fails:
            passed.append(repo)
        elif len(fails) == 1:
            near_miss.append((repo, fails[0]))

    summary = {
        "scorecard": len(sc_map),
        "csvRows": csv_rows,
        "macosIntegrity": len(mac_map),
        "parity3OS": len(par_map),
        "macosCodesign": len(cs_map),
        "winAuthenticode": len(win_map),
        "csMacSha256Matches": cs_sha_ok,
        "winParitySha256Matches": win_sha_ok,
        "parityMacSha256Matches": par_mac_ok,
        "siteCopiesMatched": site_copies_ok,
        "winSha1Only": sha1_only_win,
        "winDualSigned": dual_signed_win,
        "combinedPassed": passed,
        "combinedPassCount": len(passed),
        "combinedPassRatePct": round(100.0 * len(passed) / max(len(par_map), 1), 1),
        "singleGapNearMisses": [{"repo": r, "gap": g} for r, g in near_miss],
    }
    return errors, summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--docs-dir", default="docs")
    ap.add_argument("--site-dir", default="docs/site")
    args = ap.parse_args()
    errors, summary = verify(args.docs_dir, args.site_dir)
    print(json.dumps(summary, indent=2))
    if errors:
        print("\nVERIFICATION FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
