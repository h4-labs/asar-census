#!/usr/bin/env python3
"""Generate CSV export and zero-CDN interactive HTML explorer for the Electron Fuse Scorecard."""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil

FUSE_KEYS = [
    "RunAsNode",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "EnableCookieEncryption",
    "GrantFileProtocolExtraPrivileges",
]


def parse_ver(v: str) -> tuple[int, int, int]:
    parts = (v or "0.0.0").split(".")
    nums = []
    for p in parts[:3]:
        try:
            nums.append(int(p))
        except ValueError:
            nums.append(0)
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def precedes_cve_2026_70597(ver: str) -> bool:
    t = parse_ver(ver)
    if t == (0, 0, 0):
        return False
    if t[0] < 39:
        return True
    if t[0] == 39:
        return t < (39, 8, 8)
    if t[0] == 40:
        return t < (40, 9, 0)
    if t[0] == 41:
        return t < (41, 2, 1)
    return False


def is_fully_hardened(fuses: dict[str, str]) -> bool:
    return (
        fuses.get("RunAsNode") == "DISABLED"
        and fuses.get("EnableNodeOptionsEnvironmentVariable") == "DISABLED"
        and fuses.get("EnableNodeCliInspectArguments") == "DISABLED"
        and fuses.get("EnableEmbeddedAsarIntegrityValidation") == "ENABLED"
        and fuses.get("OnlyLoadAppFromAsar") == "ENABLED"
    )


def fuse_grade(fuses: dict[str, str], ver: str, platform: str = "") -> str:
    if not fuses:
        return "?"
    if platform == "macos" and precedes_cve_2026_70597(ver):
        return "F"
    exec_off = (
        fuses.get("RunAsNode") == "DISABLED"
        and fuses.get("EnableNodeOptionsEnvironmentVariable") == "DISABLED"
        and fuses.get("EnableNodeCliInspectArguments") == "DISABLED"
    )
    asar_int = fuses.get("EnableEmbeddedAsarIntegrityValidation") == "ENABLED"
    only_asar = fuses.get("OnlyLoadAppFromAsar") == "ENABLED"
    cookie = fuses.get("EnableCookieEncryption") == "ENABLED"
    if exec_off and asar_int and only_asar and cookie:
        return "A+"
    if exec_off and asar_int and only_asar:
        return "A"
    if exec_off and only_asar:
        return "B"
    if exec_off:
        return "C"
    disabled_cnt = sum(
        1 for k in ("RunAsNode", "EnableNodeOptionsEnvironmentVariable", "EnableNodeCliInspectArguments")
        if fuses.get(k) == "DISABLED"
    )
    return "D" if disabled_cnt > 0 else "F"


def build_csv(results: list[dict], out_csv: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(out_csv)), exist_ok=True)
    fields = [
        "repo", "tag", "publishedAt", "platform", "asset", "sizeMB", "sha256",
        "electronVersion", "grade", "fuseWireFound", "fullyHardened", "precedesCVE202670597",
        *FUSE_KEYS, "asarFiles", "unpackedFiles",
    ]
    with open(out_csv, "w", newline="", encoding="utf-8") as cf:
        w = csv.DictWriter(cf, fieldnames=fields)
        w.writeheader()
        for r in sorted(results, key=lambda x: x["repo"].lower()):
            fuses = r.get("fuses") or {}
            ver = r.get("electronVersion") or ""
            row = {
                "repo": r.get("repo", ""),
                "tag": r.get("tag", ""),
                "publishedAt": r.get("publishedAt", ""),
                "platform": r.get("platform", ""),
                "asset": r.get("asset", ""),
                "sizeMB": r.get("sizeMB", ""),
                "sha256": r.get("sha256", ""),
                "electronVersion": ver,
                "grade": fuse_grade(fuses, ver, r.get("platform", "")),
                "fuseWireFound": int(bool(r.get("fuseWireFound"))),
                "fullyHardened": int(is_fully_hardened(fuses)),
                "precedesCVE202670597": int(precedes_cve_2026_70597(ver)),
                "asarFiles": r.get("asarFiles", 0),
                "unpackedFiles": r.get("unpackedFiles", 0),
            }
            for fk in FUSE_KEYS:
                row[fk] = fuses.get(fk, "N/A")
            w.writerow(row)


def build_html(scorecard: dict, out_html: str, mac_audit: dict | None = None, parity_audit: dict | None = None, cs_audit: dict | None = None, win_audit: dict | None = None) -> None:
    # Strip raw ASAR-* heuristic counts from the public visual matrix (raw JSON link preserves them).
    slim_rows = []
    for r in scorecard.get("results", []):
        fuses = r.get("fuses") or {}
        ver = r.get("electronVersion") or ""
        slim_rows.append({
            "repo": r.get("repo", ""),
            "tag": r.get("tag", ""),
            "publishedAt": (r.get("publishedAt") or "")[:10],
            "platform": r.get("platform", ""),
            "asset": r.get("asset", ""),
            "sizeMB": r.get("sizeMB", 0),
            "sha256": r.get("sha256", ""),
            "electronVersion": ver,
            "grade": fuse_grade(fuses, ver, r.get("platform", "")),
            "fuses": {k: fuses.get(k, "N/A") for k in FUSE_KEYS},
            "hardened": is_fully_hardened(fuses),
            "cvePre": precedes_cve_2026_70597(ver),
            "cveMac": precedes_cve_2026_70597(ver) and r.get("platform") == "macos",
            "asarFiles": r.get("asarFiles", 0),
        })
    mac_rows = []
    for r in (mac_audit or {}).get("results") or []:
        pl = r.get("plist") or {}
        ek = str(pl.get("entryKey") or "")
        mac_rows.append({
            "repo": r.get("repo", ""),
            "tag": r.get("tag", ""),
            "electronVersion": r.get("electronVersion", ""),
            "grade": r.get("grade", "?"),
            "cve": bool(r.get("cve202670597Affected")),
            "asarInt": (r.get("fuses") or {}).get("EnableEmbeddedAsarIntegrityValidation", "N/A"),
            "onlyAsar": (r.get("fuses") or {}).get("OnlyLoadAppFromAsar", "N/A"),
            "plistFmt": pl.get("format", "?"),
            "entryKey": ek,
            "hasKey": bool(pl.get("hasKey")),
            "hashMatch": r.get("plistHashMatchesAsar"),
            "linuxDiff": r.get("linuxFuseDiff", ""),
        })
    parity_rows = []
    for r in (parity_audit or {}).get("results") or []:
        L, M, W = r.get("linux") or {}, r.get("macos") or {}, r.get("windows") or {}
        lf, mf, wf = L.get("fuses") or {}, M.get("fuses") or {}, W.get("fuses") or {}
        parity_rows.append({
            "repo": r.get("repo", ""),
            "sameTag": bool(r.get("sameTagAcrossAll3")),
            "lTag": L.get("tag", ""), "mTag": M.get("tag", ""), "wTag": W.get("tag", ""),
            "lGrade": L.get("grade", "?"), "mGrade": M.get("grade", "?"), "wGrade": W.get("grade", "?"),
            "lVer": L.get("electronVersion", ""), "mVer": M.get("electronVersion", ""), "wVer": W.get("electronVersion", ""),
            "lPreCve": precedes_cve_2026_70597(L.get("electronVersion", "")),
            "wPreCve": precedes_cve_2026_70597(W.get("electronVersion", "")),
            "asarInt": [lf.get("EnableEmbeddedAsarIntegrityValidation", "N/A"), mf.get("EnableEmbeddedAsarIntegrityValidation", "N/A"), wf.get("EnableEmbeddedAsarIntegrityValidation", "N/A")],
            "onlyAsar": [lf.get("OnlyLoadAppFromAsar", "N/A"), mf.get("OnlyLoadAppFromAsar", "N/A"), wf.get("OnlyLoadAppFromAsar", "N/A")],
            "runAsNode": [lf.get("RunAsNode", "N/A"), mf.get("RunAsNode", "N/A"), wf.get("RunAsNode", "N/A")],
            "nodeOpts": [lf.get("EnableNodeOptionsEnvironmentVariable", "N/A"), mf.get("EnableNodeOptionsEnvironmentVariable", "N/A"), wf.get("EnableNodeOptionsEnvironmentVariable", "N/A")],
            "divs": list(r.get("divergentFuses") or []),
        })
    cs_rows = []
    for r in (cs_audit or {}).get("results") or []:
        m = r.get("main") or {}
        f = r.get("fuses") or {}
        cs_rows.append({
            "repo": r.get("repo", ""),
            "tag": r.get("tag", ""),
            "electronVersion": r.get("electronVersion", ""),
            "grade": r.get("grade", "?"),
            "signedAll": bool(m.get("signedAll")),
            "signedAny": bool(m.get("signedAny")),
            "adhoc": bool(m.get("adhocAny")),
            "hr": bool(m.get("hardenedRuntimeAll")),
            "teamId": ",".join(m.get("teamIds") or []),
            "inj": list(m.get("injectionEntitlements") or []),
            "tcc": list(m.get("tccEntitlements") or []),
            "helperExtra": list(r.get("helperExtraInjectionEntitlements") or []),
            "helperNoHR": bool(m.get("hardenedRuntimeAll")) and bool(r.get("anyHelperMissingHardenedRuntime")),
            "runAsNode": f.get("RunAsNode", "N/A"),
            "nodeOpts": f.get("EnableNodeOptionsEnvironmentVariable", "N/A"),
            "asarInt": f.get("EnableEmbeddedAsarIntegrityValidation", "N/A"),
        })
    win_rows = []
    for r in (win_audit or {}).get("results") or []:
        ap = r.get("appPE") or {}
        ip = r.get("installerPE")
        mc = r.get("macos") or {}
        win_rows.append({
            "repo": r.get("repo", ""),
            "tag": r.get("winTag", ""),
            "kind": r.get("kind", "zip"),
            "appSigned": bool(ap.get("signed")),
            "instSigned": (bool(ip.get("signed")) if ip is not None else None),
            "dig": ("sha1+nested" if (ap.get("hasSha1") and ap.get("hasNestedSig")) else (",".join(ap.get("digestAlgs") or []) or "")),
            "ts": bool(ap.get("hasTimestamp")),
            "cn": ap.get("signerCN", ""),
            "macSigned": bool(mc.get("signedAll")) and not bool(mc.get("adhocAny")),
            "macAdhoc": bool(mc.get("adhocAny")),
            "macHR": bool(mc.get("hardenedRuntimeAll")),
            "winAsarInt": r.get("winAsarInt", "N/A"),
        })
    embedded = json.dumps({
        "generatedAt": scorecard.get("generatedAt", ""),
        "appsAudited": len(slim_rows),
        "rows": slim_rows,
        "macGeneratedAt": (mac_audit or {}).get("generatedAt", ""),
        "macRows": mac_rows,
        "parityGeneratedAt": (parity_audit or {}).get("generatedAt", ""),
        "parityRows": parity_rows,
        "csGeneratedAt": (cs_audit or {}).get("generatedAt", ""),
        "csRows": cs_rows,
        "winGeneratedAt": (win_audit or {}).get("generatedAt", ""),
        "winRows": win_rows,
    }).replace("</", "<\\/")

    html = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Electron Fuse Hardening Scorecard (2026-12) — asar-census</title>
<style>
:root{
  --bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;
  --good:#2ea043;--bad:#f85149;--warn:#d29922;--accent:#58a6ff;--code:#1f242c;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1460px;margin:0 auto;padding:24px 16px 48px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;border-bottom:1px solid var(--border);padding-bottom:16px;margin-bottom:20px}
h1{font-size:22px;margin:0 0 6px;letter-spacing:-0.01em}
.sub{color:var(--muted);margin:0;font-size:13px}
.links a{color:var(--accent);text-decoration:none;margin-left:14px;font-size:13px}
.links a:hover{text-decoration:underline}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:20px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.kpi .val{font-size:24px;font-weight:700;line-height:1.15}
.kpi .lbl{color:var(--muted);font-size:12px;margin-top:4px}
.kpi.bad .val{color:var(--bad)}
.kpi.good .val{color:var(--good)}
.kpi.warn .val{color:var(--warn)}
.bars{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px;margin-bottom:20px;display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:10px 24px}
.bar-row{font-size:12px}
.bar-head{display:flex;justify-content:space-between;margin-bottom:4px}
.bar-track{height:8px;background:var(--code);border-radius:4px;overflow:hidden}
.bar-fill{height:100%;border-radius:4px}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
input[type=search]{background:var(--panel);border:1px solid var(--border);color:var(--fg);padding:7px 10px;border-radius:6px;min-width:240px;font-size:13px}
button.chip{background:var(--panel);border:1px solid var(--border);color:var(--fg);padding:6px 10px;border-radius:6px;font-size:12px;cursor:pointer}
button.chip.active{background:var(--accent);color:#0d1117;border-color:var(--accent);font-weight:600}
.cohorts{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:14px;font-size:12px;color:var(--muted)}
.cohorts strong{margin-right:4px;color:var(--fg)}
button.cohort{background:var(--code);border:1px solid var(--border);color:var(--fg);padding:5px 10px;border-radius:6px;font-size:12px;cursor:pointer}
button.cohort.active{background:var(--good);color:#0d1117;border-color:var(--good);font-weight:600}
.table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:8px;background:var(--panel)}
table{border-collapse:collapse;width:100%;font-size:11px}
th,td{padding:5px 5.5px;border-bottom:1px solid var(--border);text-align:left;white-space:nowrap}
th{background:var(--code);color:var(--muted);font-weight:600;cursor:pointer;user-select:none;position:sticky;top:0;z-index:2}
th:first-child,td:first-child{position:sticky;left:0;background:var(--panel);z-index:1;border-right:1px solid var(--border)}
th:first-child{background:var(--code);z-index:3}
th:hover{color:var(--fg)}
tbody tr:hover,tbody tr:hover td:first-child{background:#1c2128}
tbody tr:last-child td{border-bottom:none}
a.repo{color:var(--accent);text-decoration:none;font-weight:500}
a.repo:hover{text-decoration:underline}
.badge{display:inline-block;padding:2px 6px;border-radius:4px;font-weight:600;font-size:11px}
.b-good{background:rgba(46,160,67,.18);color:#56d364}
.b-bad{background:rgba(248,81,73,.18);color:#ff7b72}
.b-warn{background:rgba(210,153,34,.2);color:#e3b341}
.b-na{background:rgba(139,148,158,.16);color:var(--muted)}
.sha{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);font-size:11px}
footer{margin-top:20px;color:var(--muted);font-size:12px;line-height:1.6}
@media print{
  :root{--bg:#fff;--panel:#fff;--border:#ccc;--fg:#111;--muted:#444;--code:#f3f4f6;--accent:#0969da}
  .controls{display:none}
  body{font-size:11px}
}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>Open-Source Electron Fuse Hardening Scorecard</h1>
    <p class="sub" id="meta-line">Offline fuse-wire audit via asar-census (zero downloaded binaries executed)</p>
  </div>
  <div class="links">
    <a href="electron_scorecard_2026-12-23.json">Raw JSON</a>
    <a href="electron_scorecard_2026-12-23.csv">CSV</a>
    <a href="macos_integrity_2026-12.json">macOS JSON</a>
    <a href="https://github.com/h4-labs/asar-census/blob/main/docs/macos-integrity-2026-12.md">macOS Audit</a>
    <a href="https://github.com/h4-labs/asar-census/blob/main/docs/parity-3os-2026-12.md">3-OS Parity</a>
    <a href="https://github.com/h4-labs/asar-census/blob/main/docs/macos-codesign-2026-12.md">Codesign Audit</a>
    <a href="https://github.com/h4-labs/asar-census/blob/main/docs/win-authenticode-2026-12.md">Win Signing</a>
    <a href="https://github.com/h4-labs/asar-census">GitHub</a>
  </div>
</header>

<section class="cohorts" aria-label="Cohort selector">
  <strong>Cohort:</strong>
  <button class="cohort active" data-cohort="all">All Releases</button>
  <button class="cohort" data-cohort="2026">2026 Releases Only</button>
  <button class="cohort" data-cohort="patched">Patched Electron Only (&ge; 39.8.8 / 40.9.0 / 41.2.1)</button>
</section>

<section id="combined-pass" style="display:none;background:var(--panel);border:1px solid var(--border);border-left:3px solid var(--warn);border-radius:8px;padding:10px 14px;margin-bottom:16px;font-size:12.5px;line-height:1.5"></section>

<section class="kpis" id="kpis"></section>
<section class="bars" id="bars"></section>

<section class="controls">
  <input id="q" type="search" placeholder="Filter repo, tag, Electron version..." autocomplete="off">
  <button class="chip active" data-filter="all">All</button>
  <button class="chip" data-filter="gradea">Grade A+ / A</button>
  <button class="chip" data-filter="hardened">Fully Hardened</button>
  <button class="chip" data-filter="runasnode">RunAsNode ON</button>
  <button class="chip" data-filter="nodeopts">NODE_OPTIONS ON</button>
  <button class="chip" data-filter="noasar">No ASAR Integrity</button>
  <button class="chip" data-filter="cvemac">macOS &lt; CVE-2026-70597 fix</button>
  <button class="chip" data-filter="linux">Linux</button>
  <button class="chip" data-filter="macos">macOS</button>
  <button class="chip" data-filter="windows">Windows</button>
</section>

<div class="table-wrap">
<table>
  <thead>
    <tr>
      <th data-sort="repo">Repository</th>
      <th data-sort="grade">Grade</th>
      <th data-sort="tag">Release</th>
      <th data-sort="platform">OS</th>
      <th data-sort="electronVersion">Electron</th>
      <th data-sort="RunAsNode">RunAsNode</th>
      <th data-sort="EnableNodeOptionsEnvironmentVariable">NODE_OPTS</th>
      <th data-sort="EnableNodeCliInspectArguments">--inspect</th>
      <th data-sort="EnableEmbeddedAsarIntegrityValidation">AsarInt</th>
      <th data-sort="OnlyLoadAppFromAsar">OnlyAsar</th>
      <th data-sort="EnableCookieEncryption">Cookie</th>
      <th data-sort="GrantFileProtocolExtraPrivileges">FileProto</th>
      <th>SHA-256</th>
    </tr>
  </thead>
  <tbody id="tbody"></tbody>
</table>
</div>

<section id="parity-3os" style="margin-top:28px">
  <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:10px;margin-bottom:10px">
    <div>
      <h2 style="font-size:17px;margin:0 0 4px">3-OS Fuse v1 Parity Audit (Linux &times; macOS &times; Windows)</h2>
      <p class="sub" id="parity-meta">Comparing official Linux, macOS, and Windows releases offline (zero binaries executed).</p>
    </div>
    <div style="display:flex;gap:6px">
      <button class="chip active" id="p-all" type="button">All (0)</button>
      <button class="chip" id="p-div" type="button">Divergent Only (0)</button>
    </div>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Repository</th>
          <th>Release</th>
          <th>Grades (L/M/W)</th>
          <th>AsarInt (L/M/W)</th>
          <th>OnlyAsar (L/M/W)</th>
          <th>RunAsNode (L/M/W)</th>
          <th>NODE_OPTS (L/M/W)</th>
          <th>Divergent Fuses</th>
        </tr>
      </thead>
      <tbody id="parity-tbody"></tbody>
    </table>
  </div>
  <p class="sub" style="margin-top:8px">Note: Electron enforces <code>EnableEmbeddedAsarIntegrityValidation</code> on macOS and Windows only (not Linux). Disabling it only on Linux while keeping <code>OnlyLoadAppFromAsar=ENABLED</code> on all three OSes matches platform support; leaving it off on Windows or leaving <code>OnlyLoadAppFromAsar</code> off on Linux is an enforcement gap.</p>
</section>

<section id="macos-codesign" style="margin-top:28px">
  <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:10px;margin-bottom:10px">
    <div>
      <h2 style="font-size:17px;margin:0 0 4px">macOS Code-Signature, Hardened Runtime &amp; Entitlements Audit</h2>
      <p class="sub" id="cs-meta">Offline Mach-O LC_CODE_SIGNATURE (CS_SuperBlob / CS_CodeDirectory / CSSLOT_ENTITLEMENTS) audit.</p>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:6px">
      <button class="chip active" id="cs-all" type="button">All (0)</button>
      <button class="chip" id="cs-inj" type="button">Injection Ents (0)</button>
      <button class="chip" id="cs-unsig" type="button">Unsigned / Ad-hoc (0)</button>
      <button class="chip" id="cs-hgap" type="button">Helper Gap (0)</button>
    </div>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Repository</th>
          <th>Grade</th>
          <th>Electron</th>
          <th>Signed</th>
          <th>HR</th>
          <th>Team ID</th>
          <th>Injection Ents (main)</th>
          <th>TCC Ents</th>
          <th>Helper Gap</th>
          <th>Fuses (R/N/A)</th>
        </tr>
      </thead>
      <tbody id="cs-tbody"></tbody>
    </table>
  </div>
  <p class="sub" style="margin-top:8px">Note: Standard V8 entitlements (<code>allow-jit</code>, <code>allow-unsigned-executable-memory</code>) are omitted from the Injection column. <code>dlv</code> = <code>disable-library-validation</code>, <code>dyld</code> = <code>allow-dyld-environment-variables</code>, <code>dep</code> = <code>disable-executable-page-protection</code>, <code>dbg</code> = <code>cs.debugger</code>. Fuses (R/N/A) = RunAsNode / NODE_OPTS / AsarInt.</p>
</section>

<section id="win-authenticode" style="margin-top:28px">
  <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:10px;margin-bottom:10px">
    <div>
      <h2 style="font-size:17px;margin:0 0 4px">Windows PE Authenticode &amp; Cross-OS Signing Parity</h2>
      <p class="sub" id="win-meta">Comparing Windows Authenticode PE signatures against macOS Developer ID / Hardened Runtime.</p>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:6px">
      <button class="chip active" id="w-all" type="button">All (0)</button>
      <button class="chip" id="w-maconly" type="button">macOS-Only Signed (0)</button>
      <button class="chip" id="w-neither" type="button">Neither Signed (0)</button>
      <button class="chip" id="w-instonly" type="button">Installer-Only (0)</button>
    </div>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Repository</th>
          <th>Tag (W)</th>
          <th>App PE</th>
          <th>Installer</th>
          <th>Digest</th>
          <th>Signer CN</th>
          <th>macOS Sig</th>
          <th>W AsarInt</th>
        </tr>
      </thead>
      <tbody id="win-tbody"></tbody>
    </table>
  </div>
  <p class="sub" style="margin-top:8px">Note: Checks embedded PE Authenticode <code>WIN_CERT_TYPE_PKCS_SIGNED_DATA</code> offline via Python + <code>openssl</code> (no CRL/OCSP/SmartScreen check). <code>vercel/hyper v3.4.1</code> is dual-signed (legacy SHA-1 primary + nested SHA-256). <code>RSSNext/Folo desktop/v1.19.0</code> signs its outer NSIS installer (SignPath Foundation) while leaving unpacked <code>Folo.exe</code> unsigned.</p>
</section>

<section id="macos-integrity" style="margin-top:28px">
  <h2 style="font-size:17px;margin:0 0 6px">macOS <code>Info.plist</code> <code>ElectronAsarIntegrity</code> Audit</h2>
  <p class="sub" id="mac-meta" style="margin-bottom:10px">Dedicated macOS .zip pass verifying Contents/Info.plist hashes against packaged app.asar headers.</p>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Repository</th>
          <th>Grade</th>
          <th>Release</th>
          <th>Electron</th>
          <th>CVE-2026-70597</th>
          <th>AsarInt</th>
          <th>OnlyAsar</th>
          <th>Info.plist</th>
          <th>Hash Match</th>
          <th>Linux Parity Diff</th>
        </tr>
      </thead>
      <tbody id="mac-tbody"></tbody>
    </table>
  </div>
</section>

<footer>
  <strong>Methodology:</strong> Official public GitHub Release archives (.tar.gz, .zip, .deb, Type-2 AppImage) were hashed with SHA-256, scanned statically for the Electron Fuse v1 sentinel (<code>dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX</code>), and immediately deleted. No binaries were executed. <code>VSCodium</code> intentionally keeps <code>RunAsNode</code> enabled for its extension host. Older Electron 12–27 builds predate later Fuse v1 slots (<code>N/A</code>). Static <code>ASAR-*</code> heuristic counts remain in the raw JSON only because minified bundles require manual review.
</footer>
</main>
<script>
const DATA = __EMBEDDED_JSON__;
const ROWS = DATA.rows || [];
let activeFilter = "all";
let activeCohort = "all";
let sortKey = "hardened";
let sortDir = -1;

function cohortRows(){
  if (activeCohort === "2026") return ROWS.filter(r => String(r.publishedAt || "").startsWith("2026"));
  if (activeCohort === "patched") return ROWS.filter(r => !r.cvePre);
  return ROWS;
}

function esc(s){
  return String(s == null ? "" : s)
    .replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;")
    .replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}

function fuseBadge(key, val){
  if (val !== "ENABLED" && val !== "DISABLED") {
    return '<span class="badge b-na">N/A</span>';
  }
  const goodWhenEnabled = (key === "EnableEmbeddedAsarIntegrityValidation" || key === "OnlyLoadAppFromAsar" || key === "EnableCookieEncryption");
  const isGood = goodWhenEnabled ? val === "ENABLED" : val === "DISABLED";
  return '<span class="badge ' + (isGood ? "b-good" : "b-bad") + '">' + val + '</span>';
}

function parseVer(v){
  const p = String(v || "0.0.0").split(".").map(x => parseInt(x, 10) || 0);
  return (p[0] || 0) * 1e6 + (p[1] || 0) * 1e3 + (p[2] || 0);
}

function renderSummary(){
  const pool = cohortRows();
  const n = pool.length || 1;
  const count = fn => pool.filter(fn).length;
  const appCount = k => pool.filter(r => r.fuses[k] === "ENABLED" || r.fuses[k] === "DISABLED").length;
  const hardened = count(r => r.hardened);
  const runAs = count(r => r.fuses.RunAsNode === "ENABLED");
  const runAsApp = appCount("RunAsNode") || 1;
  const nodeOpts = count(r => r.fuses.EnableNodeOptionsEnvironmentVariable === "ENABLED");
  const nodeOptsApp = appCount("EnableNodeOptionsEnvironmentVariable") || 1;
  const inspect = count(r => r.fuses.EnableNodeCliInspectArguments === "ENABLED");
  const inspectApp = appCount("EnableNodeCliInspectArguments") || 1;
  const asarInt = count(r => r.fuses.EnableEmbeddedAsarIntegrityValidation === "ENABLED");
  const asarIntApp = appCount("EnableEmbeddedAsarIntegrityValidation") || 1;
  const onlyAsar = count(r => r.fuses.OnlyLoadAppFromAsar === "ENABLED");
  const onlyAsarApp = appCount("OnlyLoadAppFromAsar") || 1;
  const cookie = count(r => r.fuses.EnableCookieEncryption === "ENABLED");
  const cookieApp = appCount("EnableCookieEncryption") || 1;
  const cveMac = count(r => r.cveMac);
  const macTotal = count(r => r.platform === "macos");

  const cLabel = activeCohort === "2026" ? "2026 releases" : (activeCohort === "patched" ? "patched Electron builds" : "all audited releases");
  document.getElementById("meta-line").textContent =
    "Generated " + DATA.generatedAt + " · " + pool.length + "/" + ROWS.length + " shown (" + cLabel + ") · zero binaries executed";

  const allChip = document.querySelector('[data-filter="all"]');
  if (allChip) allChip.textContent = "All (" + pool.length + ")";

  document.querySelectorAll("button.cohort").forEach(btn => {
    const c = btn.dataset.cohort;
    if (c === "all") btn.textContent = "All Releases (" + ROWS.length + ")";
    else if (c === "2026") btn.textContent = "2026 Releases (" + ROWS.filter(r => String(r.publishedAt || "").startsWith("2026")).length + ")";
    else if (c === "patched") btn.textContent = "Patched Electron (" + ROWS.filter(r => !r.cvePre).length + ")";
  });

  document.getElementById("kpis").innerHTML = [
    ["good", hardened + " / " + pool.length, "Fully hardened (" + (100*hardened/n).toFixed(1) + "%)"],
    ["bad", runAs + " / " + runAsApp, "RunAsNode ON (" + (100*runAs/runAsApp).toFixed(1) + "% of applicable)"],
    ["bad", nodeOpts + " / " + nodeOptsApp, "NODE_OPTIONS ON (" + (100*nodeOpts/nodeOptsApp).toFixed(1) + "% of applicable)"],
    ["warn", asarInt + " / " + asarIntApp, "ASAR Integrity ON (" + (100*asarInt/asarIntApp).toFixed(1) + "% of applicable)"],
    ["bad", cveMac + " / " + macTotal, "macOS < CVE-2026-70597 fix"],
  ].map(([cls, val, lbl]) =>
    '<div class="kpi ' + cls + '"><div class="val">' + esc(val) + '</div><div class="lbl">' + esc(lbl) + '</div></div>'
  ).join("");

  const bars = [
    ["RunAsNode ENABLED (risk)", runAs, runAsApp, "var(--bad)"],
    ["NODE_OPTIONS ENABLED (risk)", nodeOpts, nodeOptsApp, "var(--bad)"],
    ["--inspect ENABLED (risk)", inspect, inspectApp, "var(--bad)"],
    ["OnlyLoadAppFromAsar ENABLED", onlyAsar, onlyAsarApp, "var(--good)"],
    ["ASAR Integrity ENABLED", asarInt, asarIntApp, "var(--good)"],
    ["EnableCookieEncryption ENABLED", cookie, cookieApp, "var(--good)"],
  ];
  document.getElementById("bars").innerHTML = bars.map(([lbl, c, denom, col]) => {
    const pct = (100 * c / denom).toFixed(1);
    return '<div class="bar-row"><div class="bar-head"><span>' + esc(lbl) + '</span><span>' + c + '/' + denom + ' (' + pct + '%)</span></div>' +
      '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%;background:' + col + '"></div></div></div>';
  }).join("");
}

const GRADE_RANK = {"A+":6,"A":5,"B":4,"C":3,"D":2,"F":1,"?":0};
function gradeBadge(g){
  const cls = (g === "A+" || g === "A") ? "b-good" : (g === "B" || g === "C" ? "b-warn" : (g === "D" || g === "F" ? "b-bad" : "b-na"));
  return '<span class="badge ' + cls + '">' + esc(g || "?") + '</span>';
}

function matchesFilter(r, q){
  if (q && !(r.repo + " " + r.tag + " " + r.electronVersion + " " + r.platform + " " + (r.grade || "")).toLowerCase().includes(q)) return false;
  switch (activeFilter) {
    case "gradea": return r.grade === "A+" || r.grade === "A";
    case "hardened": return r.hardened;
    case "runasnode": return r.fuses.RunAsNode === "ENABLED";
    case "nodeopts": return r.fuses.EnableNodeOptionsEnvironmentVariable === "ENABLED";
    case "noasar": return r.fuses.EnableEmbeddedAsarIntegrityValidation !== "ENABLED";
    case "cvemac": return r.cveMac;
    case "linux":
    case "macos":
    case "windows": return r.platform === activeFilter;
    default: return true;
  }
}

function renderTable(){
  const q = document.getElementById("q").value.trim().toLowerCase();
  const filtered = cohortRows().filter(r => matchesFilter(r, q)).slice().sort((a, b) => {
    if (sortKey === "grade") {
      const diff = (GRADE_RANK[a.grade] || 0) - (GRADE_RANK[b.grade] || 0);
      if (diff !== 0) return diff * sortDir;
      return a.repo.localeCompare(b.repo);
    }
    if (sortKey === "hardened") {
      const diff = (GRADE_RANK[a.grade] || 0) - (GRADE_RANK[b.grade] || 0);
      if (diff !== 0) return diff * sortDir;
      return a.repo.localeCompare(b.repo);
    }
    if (sortKey === "electronVersion") {
      return (parseVer(a.electronVersion) - parseVer(b.electronVersion)) * sortDir;
    }
    const av = a.fuses && sortKey in a.fuses ? a.fuses[sortKey] : (a[sortKey] || "");
    const bv = b.fuses && sortKey in b.fuses ? b.fuses[sortKey] : (b[sortKey] || "");
    return String(av).localeCompare(String(bv)) * sortDir;
  });
  document.getElementById("tbody").innerHTML = filtered.map(r => {
    const verBadge = r.cveMac
      ? '<span class="badge b-bad" title="macOS build precedes CVE-2026-70597 fix">' + esc(r.electronVersion) + ' *</span>'
      : (r.cvePre ? '<span class="badge b-warn" title="EOL Electron branch (<39.8.8 / 40.9.0 / 41.2.1)">' + esc(r.electronVersion) + '</span>' : esc(r.electronVersion));
    const url = "https://github.com/" + encodeURI(r.repo);
    const shaShort = (r.sha256 || "").slice(0, 12);
    return '<tr>' +
      '<td><a class="repo" href="' + esc(url) + '" target="_blank" rel="noopener">' + esc(r.repo) + '</a></td>' +
      '<td>' + gradeBadge(r.grade) + '</td>' +
      '<td>' + esc(r.tag) + '</td>' +
      '<td>' + esc(r.platform) + '</td>' +
      '<td>' + verBadge + '</td>' +
      '<td>' + fuseBadge("RunAsNode", r.fuses.RunAsNode) + '</td>' +
      '<td>' + fuseBadge("EnableNodeOptionsEnvironmentVariable", r.fuses.EnableNodeOptionsEnvironmentVariable) + '</td>' +
      '<td>' + fuseBadge("EnableNodeCliInspectArguments", r.fuses.EnableNodeCliInspectArguments) + '</td>' +
      '<td>' + fuseBadge("EnableEmbeddedAsarIntegrityValidation", r.fuses.EnableEmbeddedAsarIntegrityValidation) + '</td>' +
      '<td>' + fuseBadge("OnlyLoadAppFromAsar", r.fuses.OnlyLoadAppFromAsar) + '</td>' +
      '<td>' + fuseBadge("EnableCookieEncryption", r.fuses.EnableCookieEncryption) + '</td>' +
      '<td>' + fuseBadge("GrantFileProtocolExtraPrivileges", r.fuses.GrantFileProtocolExtraPrivileges) + '</td>' +
      '<td class="sha" title="' + esc(r.sha256) + '">' + esc(shaShort) + '</td>' +
      '</tr>';
  }).join("");
}

document.getElementById("q").addEventListener("input", renderTable);
document.querySelectorAll("button.cohort").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("button.cohort").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeCohort = btn.dataset.cohort;
    renderSummary();
    renderTable();
  });
});
document.querySelectorAll(".controls button.chip[data-filter]").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".controls button.chip[data-filter]").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeFilter = btn.dataset.filter;
    renderTable();
  });
});
document.querySelectorAll("th[data-sort]").forEach(th => {
  th.addEventListener("click", () => {
    const k = th.dataset.sort;
    if (sortKey === k) sortDir *= -1;
    else { sortKey = k; sortDir = 1; }
    renderTable();
  });
});
function renderMacTable(){
  const mrows = (DATA.macRows || []).slice().sort((a, b) => a.repo.localeCompare(b.repo));
  const sec = document.getElementById("macos-integrity");
  if (!mrows.length) {
    if (sec) sec.style.display = "none";
    return;
  }
  const intApp = mrows.filter(r => r.asarInt === "ENABLED" || r.asarInt === "DISABLED").length;
  const intOn = mrows.filter(r => r.asarInt === "ENABLED").length;
  const matchOn = mrows.filter(r => r.asarInt === "ENABLED" && r.hashMatch === true).length;
  const cveOn = mrows.filter(r => r.cve).length;
  const diffs = mrows.filter(r => r.linuxDiff).length;
  document.getElementById("mac-meta").textContent =
    "Generated " + DATA.macGeneratedAt + " · " + mrows.length + " macOS .zip bundles · " +
    intOn + "/" + intApp + " ASAR Integrity ON (" + matchOn + "/" + intOn + " matching SHA-256) · " +
    cveOn + "/" + mrows.length + " < CVE-2026-70597 fix · " + diffs + " Linux/macOS Fuse v1 diff";
  document.getElementById("mac-tbody").innerHTML = mrows.map(r => {
    const url = "https://github.com/" + encodeURI(r.repo);
    const ek = r.entryKey && r.entryKey !== "Resources/app.asar" ? r.entryKey.replace("Resources/", "") + " only" : (r.hasKey ? "key" : "no-key");
    const hm = r.hashMatch === true ? '<span class="badge b-good">YES</span>' : (r.hashMatch === false ? '<span class="badge b-bad">NO</span>' : '<span class="badge b-na">—</span>');
    const cve = r.cve ? '<span class="badge b-bad">YES</span>' : '<span class="badge b-good">no</span>';
    const ldLabel = r.linuxDiff === "EnableEmbeddedAsarIntegrityValidation"
      ? "AsarInt (macOS " + (r.asarInt === "ENABLED" ? "on" : "off") + ")"
      : r.linuxDiff;
    const ld = r.linuxDiff ? '<span class="badge b-warn" style="font-size:10px" title="' + esc(r.linuxDiff) + '">' + esc(ldLabel) + '</span>' : '<span class="badge b-na">—</span>';
    return '<tr>' +
      '<td><a class="repo" href="' + esc(url) + '" target="_blank" rel="noopener">' + esc(r.repo) + '</a></td>' +
      '<td>' + gradeBadge(r.grade) + '</td>' +
      '<td>' + esc(r.tag) + '</td>' +
      '<td>' + esc(r.electronVersion) + '</td>' +
      '<td>' + cve + '</td>' +
      '<td>' + fuseBadge("EnableEmbeddedAsarIntegrityValidation", r.asarInt) + '</td>' +
      '<td>' + fuseBadge("OnlyLoadAppFromAsar", r.onlyAsar) + '</td>' +
      '<td>' + esc(r.plistFmt) + ' (' + esc(ek) + ')</td>' +
      '<td>' + hm + '</td>' +
      '<td>' + ld + '</td>' +
      '</tr>';
  }).join("");
}

let parityOnlyDiv = false;
function triCell(arr){
  const abbr = v => v === "ENABLED" ? "ON" : (v === "DISABLED" ? "OFF" : "N/A");
  const txt = arr.map(abbr).join(" / ");
  const uniq = new Set(arr.filter(v => v === "ENABLED" || v === "DISABLED"));
  if (uniq.size > 1) return '<span class="badge b-warn">' + esc(txt) + '</span>';
  return esc(txt);
}
function renderParityTable(){
  const prows = (DATA.parityRows || []).slice().sort((a, b) => {
    const ad = a.divs.length ? 0 : 1, bd = b.divs.length ? 0 : 1;
    if (ad !== bd) return ad - bd;
    return a.repo.localeCompare(b.repo);
  });
  const sec = document.getElementById("parity-3os");
  if (!prows.length) {
    if (sec) sec.style.display = "none";
    return;
  }
  const divCount = prows.filter(r => r.divs.length > 0).length;
  const sameTag = prows.filter(r => r.sameTag).length;
  document.getElementById("parity-meta").textContent =
    "Generated " + DATA.parityGeneratedAt + " · " + prows.length + " apps across 3 OSes · " +
    sameTag + "/" + prows.length + " same tag · " + (prows.length - divCount) + "/" + prows.length +
    " identical (" + divCount + " divergent)";
  const pAll = document.getElementById("p-all");
  const pDiv = document.getElementById("p-div");
  if (pAll) pAll.textContent = "All (" + prows.length + ")";
  if (pDiv) pDiv.textContent = "Divergent Only (" + divCount + ")";
  const shown = parityOnlyDiv ? prows.filter(r => r.divs.length > 0) : prows;
  document.getElementById("parity-tbody").innerHTML = shown.map(r => {
    const url = "https://github.com/" + encodeURI(r.repo);
    const rel = r.sameTag ? esc(r.lTag) : esc(r.lTag + " / " + r.mTag + " / " + r.wTag);
    const gStr = esc(r.lGrade + " / " + r.mGrade + " / " + r.wGrade);
    const shortDiv = d => d === "EnableEmbeddedAsarIntegrityValidation" ? "AsarInt" : (d === "OnlyLoadAppFromAsar" ? "OnlyAsar" : d);
    const divHtml = r.divs.length
      ? r.divs.map(d => '<span class="badge b-warn" style="margin-right:3px;font-size:10px" title="' + esc(d) + '">' + esc(shortDiv(d)) + '</span>').join("")
      : '<span class="badge b-na">—</span>';
    return '<tr>' +
      '<td><a class="repo" href="' + esc(url) + '" target="_blank" rel="noopener">' + esc(r.repo) + '</a></td>' +
      '<td>' + rel + '</td>' +
      '<td>' + gStr + '</td>' +
      '<td>' + triCell(r.asarInt) + '</td>' +
      '<td>' + triCell(r.onlyAsar) + '</td>' +
      '<td>' + triCell(r.runAsNode) + '</td>' +
      '<td>' + triCell(r.nodeOpts) + '</td>' +
      '<td>' + divHtml + '</td>' +
      '</tr>';
  }).join("");
}
const pAllBtn = document.getElementById("p-all");
const pDivBtn = document.getElementById("p-div");
if (pAllBtn && pDivBtn) {
  pAllBtn.addEventListener("click", () => { parityOnlyDiv = false; pAllBtn.classList.add("active"); pDivBtn.classList.remove("active"); renderParityTable(); });
  pDivBtn.addEventListener("click", () => { parityOnlyDiv = true; pDivBtn.classList.add("active"); pAllBtn.classList.remove("active"); renderParityTable(); });
}

let csMode = "all";
function shortEnt(k){
  const map = {
    "com.apple.security.cs.disable-library-validation": "dlv",
    "com.apple.security.cs.allow-dyld-environment-variables": "dyld",
    "com.apple.security.cs.disable-executable-page-protection": "dep",
    "com.apple.security.cs.debugger": "dbg",
    "com.apple.security.get-task-allow": "get-task-allow",
    "com.apple.security.device.audio-input": "mic",
    "com.apple.security.device.camera": "cam",
    "com.apple.security.automation.apple-events": "apple-events",
    "com.apple.security.personal-information.location": "loc",
    "com.apple.security.personal-information.addressbook": "contacts",
    "com.apple.security.personal-information.calendars": "cal",
  };
  return map[k] || k.split(".").pop();
}
function renderCodesignTable(){
  const crows = (DATA.csRows || []).slice().sort((a, b) => {
    const ai = a.inj.length ? 0 : 1, bi = b.inj.length ? 0 : 1;
    if (ai !== bi) return ai - bi;
    if (a.hr !== b.hr) return a.hr ? 1 : -1;
    return a.repo.localeCompare(b.repo);
  });
  const sec = document.getElementById("macos-codesign");
  if (!crows.length) {
    if (sec) sec.style.display = "none";
    return;
  }
  const hrCnt = crows.filter(r => r.hr).length;
  const injCnt = crows.filter(r => r.inj.length > 0).length;
  const unsigCnt = crows.filter(r => !r.signedAll || r.adhoc).length;
  const hgapCnt = crows.filter(r => r.helperExtra.length > 0 || r.helperNoHR).length;
  const compCnt = crows.filter(r => r.inj.length > 0 && (r.runAsNode === "ENABLED" || r.nodeOpts === "ENABLED" || r.asarInt !== "ENABLED")).length;
  document.getElementById("cs-meta").textContent =
    "Generated " + DATA.csGeneratedAt + " · " + crows.length + " apps · " + hrCnt + "/" + crows.length +
    " Hardened Runtime · " + injCnt + "/" + crows.length + " main injection ent(s) (" + compCnt + " compound) · " + unsigCnt + " unsigned/ad-hoc";
  document.getElementById("cs-all").textContent = "All (" + crows.length + ")";
  document.getElementById("cs-inj").textContent = "Injection Ents (" + injCnt + ")";
  document.getElementById("cs-unsig").textContent = "Unsigned / Ad-hoc (" + unsigCnt + ")";
  document.getElementById("cs-hgap").textContent = "Helper Gap (" + hgapCnt + ")";
  const shown = crows.filter(r => {
    if (csMode === "inj") return r.inj.length > 0;
    if (csMode === "unsig") return !r.signedAll || r.adhoc;
    if (csMode === "hgap") return r.helperExtra.length > 0 || r.helperNoHR;
    return true;
  });
  document.getElementById("cs-tbody").innerHTML = shown.map(r => {
    const url = "https://github.com/" + encodeURI(r.repo);
    const sigHtml = r.adhoc ? '<span class="badge b-warn">ad-hoc</span>' : (r.signedAll ? '<span class="badge b-good">yes</span>' : '<span class="badge b-bad">NO</span>');
    const hrHtml = r.hr ? '<span class="badge b-good">ON</span>' : '<span class="badge b-bad">OFF</span>';
    const injHtml = r.inj.length
      ? r.inj.map(k => '<span class="badge b-bad" style="margin-right:3px;font-size:10px" title="' + esc(k) + '">' + esc(shortEnt(k)) + '</span>').join("")
      : '<span class="badge b-na">—</span>';
    const tccHtml = r.tcc.length ? esc(r.tcc.map(shortEnt).join(", ")) : '<span class="badge b-na">—</span>';
    const hg = [];
    if (r.helperExtra.length) hg.push("+" + r.helperExtra.map(shortEnt).join(","));
    if (r.helperNoHR) hg.push("no-HR");
    const hgHtml = hg.length ? '<span class="badge b-warn" style="font-size:10px">' + esc(hg.join("; ")) + '</span>' : '<span class="badge b-na">—</span>';
    const fmtF = v => v === "ENABLED" ? "ON" : (v === "DISABLED" ? "OFF" : "N/A");
    const fStr = fmtF(r.runAsNode) + "/" + fmtF(r.nodeOpts) + "/" + fmtF(r.asarInt);
    return '<tr>' +
      '<td><a class="repo" href="' + esc(url) + '" target="_blank" rel="noopener">' + esc(r.repo) + '</a></td>' +
      '<td>' + gradeBadge(r.grade) + '</td>' +
      '<td>' + esc(r.electronVersion) + '</td>' +
      '<td>' + sigHtml + '</td>' +
      '<td>' + hrHtml + '</td>' +
      '<td>' + esc(r.teamId || "—") + '</td>' +
      '<td>' + injHtml + '</td>' +
      '<td>' + tccHtml + '</td>' +
      '<td>' + hgHtml + '</td>' +
      '<td>' + esc(fStr) + '</td>' +
      '</tr>';
  }).join("");
}
["all","inj","unsig","hgap"].forEach(mode => {
  const btn = document.getElementById("cs-" + mode);
  if (!btn) return;
  btn.addEventListener("click", () => {
    csMode = mode;
    ["all","inj","unsig","hgap"].forEach(m => {
      const x = document.getElementById("cs-" + m);
      if (x) x.classList.toggle("active", m === mode);
    });
    renderCodesignTable();
  });
});

let winMode = "all";
function renderWinTable(){
  const wrows = (DATA.winRows || []).slice().sort((a, b) => {
    if (a.appSigned !== b.appSigned) return a.appSigned ? 1 : -1;
    return a.repo.localeCompare(b.repo);
  });
  const sec = document.getElementById("win-authenticode");
  if (!wrows.length) {
    if (sec) sec.style.display = "none";
    return;
  }
  const appCnt = wrows.filter(r => r.appSigned).length;
  const macOnlyCnt = wrows.filter(r => !r.appSigned && r.macSigned).length;
  const neitherCnt = wrows.filter(r => !r.appSigned && !r.macSigned).length;
  const instOnlyCnt = wrows.filter(r => !r.appSigned && r.instSigned === true).length;
  document.getElementById("win-meta").textContent =
    "Generated " + DATA.winGeneratedAt + " · " + wrows.length + " apps · " + appCnt + "/" + wrows.length +
    " Windows app .exe signed · " + macOnlyCnt + " macOS-only signed · " + neitherCnt + " neither · " + instOnlyCnt + " installer-only";
  document.getElementById("w-all").textContent = "All (" + wrows.length + ")";
  document.getElementById("w-maconly").textContent = "macOS-Only Signed (" + macOnlyCnt + ")";
  document.getElementById("w-neither").textContent = "Neither Signed (" + neitherCnt + ")";
  document.getElementById("w-instonly").textContent = "Installer-Only (" + instOnlyCnt + ")";
  const shown = wrows.filter(r => {
    if (winMode === "maconly") return !r.appSigned && r.macSigned;
    if (winMode === "neither") return !r.appSigned && !r.macSigned;
    if (winMode === "instonly") return !r.appSigned && r.instSigned === true;
    return true;
  });
  document.getElementById("win-tbody").innerHTML = shown.map(r => {
    const url = "https://github.com/" + encodeURI(r.repo);
    const appHtml = r.appSigned ? '<span class="badge b-good">yes</span>' : '<span class="badge b-bad">NO</span>';
    const instHtml = r.instSigned === true ? '<span class="badge b-good">yes</span>' : (r.instSigned === false ? '<span class="badge b-bad">NO</span>' : '<span class="badge b-na">n/a (' + esc(r.kind) + ')</span>');
    const digHtml = r.dig ? (r.dig === "sha1+nested" ? '<span class="badge b-warn" style="font-size:10px">sha1+nested</span>' : esc(r.dig)) : '<span class="badge b-na">—</span>';
    const cnShort = r.cn ? (r.cn.length > 28 ? r.cn.slice(0, 27) + "…" : r.cn) : "—";
    const macHtml = r.macAdhoc ? '<span class="badge b-warn">ad-hoc</span>' : (r.macHR ? '<span class="badge b-good">yes (HR)</span>' : (r.macSigned ? '<span class="badge b-good">yes</span>' : '<span class="badge b-bad">NO</span>'));
    const aiHtml = r.winAsarInt === "ENABLED" ? '<span class="badge b-good">ON</span>' : (r.winAsarInt === "DISABLED" ? '<span class="badge b-bad">OFF</span>' : '<span class="badge b-na">N/A</span>');
    return '<tr>' +
      '<td><a class="repo" href="' + esc(url) + '" target="_blank" rel="noopener">' + esc(r.repo) + '</a></td>' +
      '<td>' + esc(r.tag) + '</td>' +
      '<td>' + appHtml + '</td>' +
      '<td>' + instHtml + '</td>' +
      '<td>' + digHtml + '</td>' +
      '<td title="' + esc(r.cn) + '">' + esc(cnShort) + '</td>' +
      '<td>' + macHtml + '</td>' +
      '<td>' + aiHtml + '</td>' +
      '</tr>';
  }).join("");
}
["all","maconly","neither","instonly"].forEach(mode => {
  const btn = document.getElementById("w-" + mode);
  if (!btn) return;
  btn.addEventListener("click", () => {
    winMode = mode;
    ["all","maconly","neither","instonly"].forEach(m => {
      const x = document.getElementById("w-" + m);
      if (x) x.classList.toggle("active", m === mode);
    });
    renderWinTable();
  });
});

function renderCombinedPass(){
  const box = document.getElementById("combined-pass");
  const prows = DATA.parityRows || [];
  const crows = DATA.csRows || [];
  const wrows = DATA.winRows || [];
  const mrows = DATA.macRows || [];
  if (!box || !prows.length || !crows.length || !wrows.length || !mrows.length) return;
  const byRepo = arr => Object.fromEntries(arr.map(r => [r.repo, r]));
  const csBy = byRepo(crows), winBy = byRepo(wrows), macBy = byRepo(mrows);
  const passed = [], nearMiss = [];
  for (const p of prows) {
    const c = csBy[p.repo], w = winBy[p.repo], m = macBy[p.repo];
    if (!c || !w || !m) continue;
    const fails = [];
    if (!(p.mGrade === "A+" || p.mGrade === "A") || !(p.wGrade === "A+" || p.wGrade === "A")) fails.push("mac/win fuses");
    if (p.runAsNode[0] !== "DISABLED" || p.onlyAsar[0] !== "ENABLED") fails.push("linux fuses");
    if (m.cve || p.lPreCve || p.wPreCve) fails.push("EOL Electron / macOS CVE-2026-70597");
    if (m.asarInt === "ENABLED" && m.hashMatch !== true) fails.push("Info.plist hash");
    if (!c.signedAll || c.adhoc || !c.hr) fails.push("macOS DevID/HR");
    if (c.inj.length > 0) fails.push("main inj ents");
    if (c.helperExtra.length > 0 || c.helperNoHR) fails.push("helper ents/HR");
    if (!w.appSigned || !w.ts || w.dig === "sha1") fails.push("Win Authenticode");
    if (fails.length === 0) passed.push(p.repo);
    else if (fails.length === 1) nearMiss.push(p.repo + " (" + fails[0] + ")");
  }
  const pct = (100 * passed.length / prows.length).toFixed(1);
  box.style.display = "block";
  box.innerHTML =
    "<strong>Combined 3-OS Pass Rate (" + prows.length + "-app intersection): " +
    passed.length + " / " + prows.length + " (" + pct + "%)</strong> &mdash; " +
    (passed.length ? "<code>" + esc(passed.join(", ")) + "</code>. " : "") +
    "Requires A+/A fuses on macOS &amp; Windows (plus Linux RunAsNode=OFF &amp; OnlyLoadAppFromAsar=ON), patched Electron, matching macOS Info.plist hash, Developer ID + Hardened Runtime with zero main/helper injection entitlements, and timestamped non-SHA-1-only Windows Authenticode on the installed main <code>.exe</code>." +
    (nearMiss.length ? " Single-gap near-misses: " + nearMiss.map(x => "<code>" + esc(x) + "</code>").join(", ") + "." : "");
}

renderSummary();
renderCombinedPass();
renderTable();
renderParityTable();
renderCodesignTable();
renderWinTable();
renderMacTable();
</script>
</body>
</html>
""".replace("__EMBEDDED_JSON__", embedded)

    os.makedirs(os.path.dirname(os.path.abspath(out_html)), exist_ok=True)
    with open(out_html, "w", encoding="utf-8") as fh:
        fh.write(html)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-in", default="docs/electron_scorecard_2026-12-23.json")
    ap.add_argument("--macos-json-in", default="docs/macos_integrity_2026-12.json")
    ap.add_argument("--csv-out", default="docs/electron_scorecard_2026-12-23.csv")
    ap.add_argument("--site-dir", default="docs/site")
    args = ap.parse_args()

    scorecard = json.load(open(args.json_in, "r", encoding="utf-8"))
    mac_audit = json.load(open(args.macos_json_in, "r", encoding="utf-8")) if os.path.isfile(args.macos_json_in) else None
    parity_json = os.path.join(os.path.dirname(args.json_in), "parity_3os_2026-12.json")
    parity_audit = json.load(open(parity_json, "r", encoding="utf-8")) if os.path.isfile(parity_json) else None
    cs_json = os.path.join(os.path.dirname(args.json_in), "macos_codesign_2026-12.json")
    cs_audit = json.load(open(cs_json, "r", encoding="utf-8")) if os.path.isfile(cs_json) else None
    win_json = os.path.join(os.path.dirname(args.json_in), "win_authenticode_2026-12.json")
    win_audit = json.load(open(win_json, "r", encoding="utf-8")) if os.path.isfile(win_json) else None
    build_csv(scorecard.get("results", []), args.csv_out)
    build_html(scorecard, os.path.join(args.site_dir, "index.html"), mac_audit=mac_audit, parity_audit=parity_audit, cs_audit=cs_audit, win_audit=win_audit)
    shutil.copy2(args.json_in, os.path.join(args.site_dir, os.path.basename(args.json_in)))
    shutil.copy2(args.csv_out, os.path.join(args.site_dir, os.path.basename(args.csv_out)))
    if mac_audit is not None:
        shutil.copy2(args.macos_json_in, os.path.join(args.site_dir, os.path.basename(args.macos_json_in)))
    if parity_audit is not None:
        shutil.copy2(parity_json, os.path.join(args.site_dir, os.path.basename(parity_json)))
    if cs_audit is not None:
        shutil.copy2(cs_json, os.path.join(args.site_dir, os.path.basename(cs_json)))
    if win_audit is not None:
        shutil.copy2(win_json, os.path.join(args.site_dir, os.path.basename(win_json)))
    print(f"wrote {args.csv_out} and {args.site_dir}/index.html ({len(scorecard.get('results', []))} apps, {len((mac_audit or {}).get('results') or [])} macOS, {len((parity_audit or {}).get('results') or [])} 3-OS, {len((cs_audit or {}).get('results') or [])} codesign, {len((win_audit or {}).get('results') or [])} win-auth)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
