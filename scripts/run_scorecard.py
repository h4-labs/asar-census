#!/usr/bin/env python3
"""Offline Electron Fuse & ASAR Hardening Scorecard runner.

Downloads public open-source Electron desktop release archives (.tar.gz / .zip)
from official GitHub Releases, computes SHA-256, extracts strictly offline
(NEVER executes any downloaded binary or script), runs `asar-census scan`,
records aggregate fuse/version/rule metrics, and deletes the temporary archive.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

CANDIDATE_REPOS = [
    "mattermost/desktop",
    "RocketChat/Rocket.Chat.Electron",
    "Eugeny/tabby",
    "marktext/marktext",
    "balena-io/etcher",
    "toeverything/AFFiNE",
    "logseq/logseq",
    "electron/fiddle",
    "VSCodium/vscodium",
    "usebruno/bruno",
    "Kong/insomnia",
    "jgraph/drawio-desktop",
    "laurent22/joplin",
    "element-hq/element-desktop",
    "zulip/zulip-desktop",
    "beekeeper-studio/beekeeper-studio",
    "FreeTubeApp/FreeTube",
    "mifi/lossless-cut",
    "ferdium/ferdium-app",
    "vercel/hyper",
    "mockoon/mockoon",
    "responsively-org/responsively-app",
    "agalwood/Motrix",
    "Heroic-Games-Launcher/HeroicGamesLauncher",
    "janhq/jan",
    "redis/RedisInsight",
    "upscayl/upscayl",
    "sindresorhus/caprine",
    "desktop/desktop",
    "bitwarden/clients",
    "signalapp/Signal-Desktop",
]


def discover_asset(repo: str) -> dict | None:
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
    assets = []
    for a in rel.get("assets") or []:
        name = a.get("name") or ""
        low = name.lower()
        size = int(a.get("size") or 0)
        if size < 35_000_000 or size > 260_000_000:
            continue
        if not (low.endswith(".tar.gz") or low.endswith(".zip")):
            continue
        if any(bad in low for bad in ("reh-", "symbol", "debug", "chromedriver", "ffmpeg", "source", "arm64", "aarch64", "armv7", "riscv", "ia32", "i386", "updater", "blockmap")):
            continue
        if not any(ok in low for ok in ("linux", "win", "darwin", "mac")):
            continue
        # Prefer linux tar.gz/zip -> win zip -> darwin zip
        prio = 0 if "linux" in low else (1 if "win" in low else 2)
        assets.append((prio, size, name, a.get("browser_download_url")))
    if not assets:
        return None
    assets.sort()
    _, size, name, url = assets[0]
    return {
        "repo": repo,
        "tag": rel.get("tag_name") or "",
        "publishedAt": rel.get("published_at") or "",
        "asset": name,
        "sizeBytes": size,
        "url": url,
    }


def download_with_sha256(url: str, dst: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "h4-labs-asar-census/0.2"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=180) as resp, open(dst, "wb") as f:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            f.write(chunk)
    return h.hexdigest()


def safe_extract(archive_path: str, dst: str) -> None:
    low = archive_path.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for member in zf.infolist():
                target = os.path.abspath(os.path.join(dst, member.filename))
                if not target.startswith(os.path.abspath(dst) + os.sep) and target != os.path.abspath(dst):
                    continue
                zf.extract(member, dst)
    elif low.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk():
                    continue
                target = os.path.abspath(os.path.join(dst, member.name))
                if not target.startswith(os.path.abspath(dst) + os.sep) and target != os.path.abspath(dst):
                    continue
                tf.extract(member, dst)


def find_root_dir(extracted: str) -> str:
    # If archive contains a single top-level directory, descend into it.
    entries = os.listdir(extracted)
    if len(entries) == 1:
        p = os.path.join(extracted, entries[0])
        if os.path.isdir(p):
            return p
    return extracted


def run_scan(bin_path: str, target_dir: str) -> dict | None:
    proc = subprocess.run(
        [bin_path, "scan", "--format", "json", target_dir],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if not proc.stdout.strip():
        return None
    return json.loads(proc.stdout)


def summarize_result(meta: dict, sha256: str, scan: dict) -> dict:
    fuses_obj = scan.get("fuses") or {}
    by_name = fuses_obj.get("byName") or {}
    rule_counts: dict[str, int] = {}
    for fd in scan.get("findings") or []:
        rid = fd.get("ruleId") or "UNKNOWN"
        rule_counts[rid] = rule_counts.get(rid, 0) + 1
    return {
        "repo": meta["repo"],
        "tag": meta["tag"],
        "publishedAt": meta["publishedAt"],
        "asset": meta["asset"],
        "sizeMB": round(meta["sizeBytes"] / 1e6, 1),
        "sha256": sha256,
        "fuseWireFound": bool(fuses_obj.get("found")),
        "electronVersion": fuses_obj.get("electronVersion") or "",
        "fuses": {
            "RunAsNode": by_name.get("RunAsNode", ""),
            "EnableCookieEncryption": by_name.get("EnableCookieEncryption", ""),
            "EnableNodeOptionsEnvironmentVariable": by_name.get("EnableNodeOptionsEnvironmentVariable", ""),
            "EnableNodeCliInspectArguments": by_name.get("EnableNodeCliInspectArguments", ""),
            "EnableEmbeddedAsarIntegrityValidation": by_name.get("EnableEmbeddedAsarIntegrityValidation", ""),
            "OnlyLoadAppFromAsar": by_name.get("OnlyLoadAppFromAsar", ""),
            "GrantFileProtocolExtraPrivileges": by_name.get("GrantFileProtocolExtraPrivileges", ""),
        },
        "asarFiles": scan.get("asarFiles", 0),
        "unpackedFiles": scan.get("unpackedFiles", 0),
        "ruleCounts": dict(sorted(rule_counts.items())),
        "criticalCount": scan.get("criticalCount", 0),
        "highCount": scan.get("highCount", 0),
        "mediumCount": scan.get("mediumCount", 0),
        "lowCount": scan.get("lowCount", 0),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--max-apps", type=int, default=15)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    results = []
    skipped = []
    for repo in CANDIDATE_REPOS:
        if len(results) >= args.max_apps:
            break
        meta = discover_asset(repo)
        if not meta:
            skipped.append({"repo": repo, "reason": "no matching tar.gz/zip release asset"})
            continue
        print(f"[{len(results)+1}/{args.max_apps}] downloading {repo} {meta['tag']} ({meta['asset']}, {round(meta['sizeBytes']/1e6,1)} MB)...", flush=True)
        with tempfile.TemporaryDirectory(prefix="asar_sc_") as tmp:
            arc = os.path.join(tmp, meta["asset"])
            ext = os.path.join(tmp, "extracted")
            os.makedirs(ext, exist_ok=True)
            try:
                sha = download_with_sha256(meta["url"], arc)
                safe_extract(arc, ext)
                os.remove(arc)
                root_dir = find_root_dir(ext)
                scan = run_scan(args.bin, root_dir)
                if not scan or (not (scan.get("fuses") or {}).get("found") and scan.get("asarFiles", 0) == 0):
                    skipped.append({"repo": repo, "reason": "no Electron fuse wire or app.asar detected"})
                    continue
                row = summarize_result(meta, sha, scan)
                results.append(row)
                print(
                    f"  OK electron={row['electronVersion'] or '?'} "
                    f"RunAsNode={row['fuses']['RunAsNode']} "
                    f"NODE_OPT={row['fuses']['EnableNodeOptionsEnvironmentVariable']} "
                    f"AsarInt={row['fuses']['EnableEmbeddedAsarIntegrityValidation']} "
                    f"OnlyAsar={row['fuses']['OnlyLoadAppFromAsar']} "
                    f"asarFiles={row['asarFiles']} rules={row['ruleCounts']}",
                    flush=True,
                )
            except Exception as exc:
                skipped.append({"repo": repo, "reason": str(exc)})
                print(f"  SKIP {repo}: {exc}", flush=True)

    payload = {
        "generatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "appsAudited": len(results),
        "results": results,
        "skipped": skipped,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\nDONE: audited {len(results)} real Electron apps -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
