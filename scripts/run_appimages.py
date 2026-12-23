#!/usr/bin/env python3
"""Offline AppImage Electron Fuse & ASAR Scorecard extender.

Uses strict SquashFS v4.0 superblock validation (magic, version 4.0, power-of-2
block size, valid bytes_used) and ELF64 section-end offset to locate the real
SquashFS payload inside Type-2 AppImages, extracts strictly offline with
`unsquashfs` (NEVER executes any AppImage), scans with `asar-census`, and
merges results into the existing scorecard JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import tempfile
import urllib.request

APPIMAGE_REPOS = [
    "obsidianmd/obsidian-releases",
    "redis/RedisInsight",
    "zulip/zulip-desktop",
    "mockoon/mockoon",
    "actualbudget/actual",
    "mifi/lossless-cut",
    "FreeTubeApp/FreeTube",
    "beekeeper-studio/beekeeper-studio",
    "element-hq/element-desktop",
    "responsively-org/responsively-app",
    "CherryHQ/cherry-studio",
    "Mintplex-Labs/anything-llm",
]


def discover_appimage(repo: str) -> dict | None:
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
        name = a.get("name") or ""
        low = name.lower()
        size = int(a.get("size") or 0)
        if not low.endswith(".appimage") or size < 40_000_000 or size > 350_000_000:
            continue
        if any(bad in low for bad in ("arm64", "aarch64", "armv7", "i386", "ia32", "riscv")):
            continue
        cands.append((size, name, a.get("browser_download_url")))
    if not cands:
        return None
    cands.sort()
    size, name, url = cands[0]
    return {
        "repo": repo,
        "tag": rel.get("tag_name") or "",
        "publishedAt": rel.get("published_at") or "",
        "platform": "linux",
        "asset": name,
        "sizeBytes": size,
        "url": url,
    }


def download_with_sha256(url: str, dst: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "h4-labs-asar-census/0.2"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=240) as resp, open(dst, "wb") as f:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            f.write(chunk)
    return h.hexdigest()


def is_valid_squashfs4(buf: bytes, off: int, file_size: int) -> bool:
    if off < 0 or off + 96 > len(buf):
        return False
    if buf[off : off + 4] != b"hsqs":
        return False
    block_size = struct.unpack_from("<I", buf, off + 12)[0]
    comp_id = struct.unpack_from("<H", buf, off + 20)[0]
    ver_maj, ver_min = struct.unpack_from("<HH", buf, off + 28)
    bytes_used = struct.unpack_from("<Q", buf, off + 40)[0]
    if ver_maj != 4 or ver_min != 0:
        return False
    if comp_id not in (1, 2, 3, 4, 5, 6):
        return False
    if block_size < 4096 or block_size > 1048576 or (block_size & (block_size - 1)) != 0:
        return False
    if bytes_used < 4096 or off + bytes_used > file_size + 4096:
        return False
    return True


def find_squashfs_offset(path: str) -> int:
    file_size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(min(file_size, 8 << 20))
    # 1. Check exact ELF64 section-table end offset first (standard Type-2 AppImage runtime).
    if len(head) >= 64 and head[:4] == b"\x7fELF" and head[4] == 2:
        e_shoff = struct.unpack_from("<Q", head, 40)[0]
        e_shentsize = struct.unpack_from("<H", head, 58)[0]
        e_shnum = struct.unpack_from("<H", head, 60)[0]
        elf_end = e_shoff + e_shentsize * e_shnum
        if is_valid_squashfs4(head, elf_end, file_size):
            return elf_end
    # 2. Scan first 8 MiB for a validated SquashFS v4.0 superblock.
    idx = 0
    while True:
        idx = head.find(b"hsqs", idx)
        if idx < 0:
            break
        if is_valid_squashfs4(head, idx, file_size):
            return idx
        idx += 4
    raise RuntimeError("valid SquashFS v4.0 superblock not found in first 8 MiB")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--scorecard", required=True)
    args = ap.parse_args()

    sc = json.load(open(args.scorecard, encoding="utf-8"))
    existing = {r["repo"] for r in sc["results"]}
    added = 0

    for repo in APPIMAGE_REPOS:
        if repo in existing:
            continue
        meta = discover_appimage(repo)
        if not meta:
            print(f"SKIP {repo}: no x64 AppImage asset", flush=True)
            continue
        print(f"Checking {repo} {meta['tag']} ({meta['asset']}, {round(meta['sizeBytes']/1e6,1)} MB)...", flush=True)
        with tempfile.TemporaryDirectory(prefix="asar_ai_") as tmp:
            arc = os.path.join(tmp, meta["asset"])
            ext = os.path.join(tmp, "sq")
            try:
                sha = download_with_sha256(meta["url"], arc)
                off = find_squashfs_offset(arc)
                proc = subprocess.run(
                    ["unsquashfs", "-no-progress", "-f", "-o", str(off), "-d", ext, arc],
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                os.remove(arc)
                if not os.path.isdir(ext) or not os.listdir(ext):
                    raise RuntimeError(f"unsquashfs empty (rc={proc.returncode}, off={off}): {proc.stderr[:160]}")
                scan_proc = subprocess.run(
                    [args.bin, "scan", "--format", "json", ext],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if not scan_proc.stdout.strip():
                    raise RuntimeError("empty asar-census output")
                scan = json.loads(scan_proc.stdout)
                fuses_obj = scan.get("fuses") or {}
                by_name = fuses_obj.get("byName") or {}
                rule_counts: dict[str, int] = {}
                for fd in scan.get("findings") or []:
                    rid = fd.get("ruleId") or "UNKNOWN"
                    rule_counts[rid] = rule_counts.get(rid, 0) + 1
                row = {
                    "repo": meta["repo"],
                    "tag": meta["tag"],
                    "publishedAt": meta["publishedAt"],
                    "platform": "linux",
                    "asset": meta["asset"],
                    "sizeMB": round(meta["sizeBytes"] / 1e6, 1),
                    "sha256": sha,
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
                sc["results"].append(row)
                sc["skipped"] = [s for s in sc.get("skipped", []) if s.get("repo") != repo]
                added += 1
                print(
                    f"  OK off={off} electron={row['electronVersion'] or '?'} "
                    f"RunAsNode={row['fuses']['RunAsNode']} "
                    f"NODE_OPT={row['fuses']['EnableNodeOptionsEnvironmentVariable']} "
                    f"Inspect={row['fuses']['EnableNodeCliInspectArguments']} "
                    f"AsarInt={row['fuses']['EnableEmbeddedAsarIntegrityValidation']} "
                    f"OnlyAsar={row['fuses']['OnlyLoadAppFromAsar']} "
                    f"Cookie={row['fuses']['EnableCookieEncryption']}",
                    flush=True,
                )
            except Exception as exc:
                print(f"  SKIP {repo}: {exc}", flush=True)

    sc["appsAudited"] = len(sc["results"])
    with open(args.scorecard, "w", encoding="utf-8") as f:
        json.dump(sc, f, indent=2)
        f.write("\n")
    print(f"\nDONE: added {added} AppImage apps (total={sc['appsAudited']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
