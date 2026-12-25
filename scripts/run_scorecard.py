#!/usr/bin/env python3
"""Offline Electron Fuse & ASAR Hardening Scorecard runner.

Downloads public open-source Electron desktop release archives (.tar.gz / .zip / .deb / .AppImage)
from official GitHub Releases, computes SHA-256, extracts strictly offline
(AppImages via `unsquashfs -o <offset>`, .deb via `dpkg-deb -x` — NEVER executes any downloaded binary),
runs `asar-census scan`, records aggregate fuse/version/rule metrics, and deletes the archive.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

CANDIDATE_REPOS = [
    "toeverything/AFFiNE",
    "jgraph/drawio-desktop",
    "agalwood/Motrix",
    "Eugeny/tabby",
    "electron/fiddle",
    "ferdium/ferdium-app",
    "marktext/marktext",
    "balena-io/etcher",
    "logseq/logseq",
    "VSCodium/vscodium",
    "usebruno/bruno",
    "laurent22/joplin",
    "vercel/hyper",
    "mattermost/desktop",
    "RocketChat/Rocket.Chat.Electron",
    "standardnotes/app",
    "mifi/lossless-cut",
    "Heroic-Games-Launcher/HeroicGamesLauncher",
    "redis/RedisInsight",
    "actualbudget/actual",
    "upscayl/upscayl",
    "FreeTubeApp/FreeTube",
    "beekeeper-studio/beekeeper-studio",
    "zulip/zulip-desktop",
    "element-hq/element-desktop",
    "mockoon/mockoon",
    "responsively-org/responsively-app",
    "janhq/jan",
    "CherryHQ/cherry-studio",
    "Mintplex-Labs/anything-llm",
    "sindresorhus/caprine",
    "desktop/desktop",
    "Kong/insomnia",
    "bitwarden/clients",
    "obsidianmd/obsidian-releases",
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
    has_unsquashfs = subprocess.call(["which", "unsquashfs"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    has_dpkg_deb = subprocess.call(["which", "dpkg-deb"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    assets = []
    for a in rel.get("assets") or []:
        name = a.get("name") or ""
        low = name.lower()
        size = int(a.get("size") or 0)
        if size < 35_000_000 or size > 420_000_000:
            continue
        is_arc = low.endswith(".tar.gz") or low.endswith(".zip")
        is_deb = has_dpkg_deb and low.endswith(".deb")
        is_appimg = has_unsquashfs and low.endswith(".appimage")
        if not (is_arc or is_deb or is_appimg):
            continue
        if any(bad in low for bad in ("reh-", "symbol", "debug", "chromedriver", "ffmpeg", "source", "vendor", "arm64", "aarch64", "armv7", "armhf", "riscv", "ia32", "i386", "updater", "blockmap", "inso-")):
            continue
        if not (is_appimg or is_deb) and not any(ok in low for ok in ("linux", "win", "darwin", "mac", "x64", "amd64", "x86_64")):
            continue
        if "mac" in low or "darwin" in low:
            plat = "macos"
        elif "win" in low:
            plat = "windows"
        else:
            plat = "linux"
        # Prefer linux tar.gz/zip -> deb -> win zip -> macos zip -> AppImage
        prio = 0 if (is_arc and plat == "linux") else (1 if is_deb else (2 if (is_arc and plat == "windows") else (3 if (is_arc and plat == "macos") else 4)))
        assets.append((prio, size, plat, name, a.get("browser_download_url")))
    if not assets:
        return None
    assets.sort()
    _, size, plat, name, url = assets[0]
    return {
        "repo": repo,
        "tag": rel.get("tag_name") or "",
        "publishedAt": rel.get("published_at") or "",
        "platform": plat,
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


def _valid_sqfs_v4(buf: bytes, off: int, file_size: int) -> bool:
    import struct

    if off < 4096 or off + 96 > file_size or len(buf) < 96 or buf[:4] != b"hsqs":
        return False
    block_size = struct.unpack_from("<I", buf, 12)[0]
    s_major, s_minor = struct.unpack_from("<HH", buf, 28)
    bytes_used = struct.unpack_from("<Q", buf, 40)[0]
    if s_major != 4 or s_minor != 0:
        return False
    if block_size < 4096 or block_size > 1048576 or (block_size & (block_size - 1)) != 0:
        return False
    return 96 <= bytes_used <= (file_size - off)


def find_squashfs_offset(path: str) -> int:
    # Type-2 AppImages append SquashFS ("hsqs") right after the ELF runtime.
    # Parse ELF64 section headers (e_shoff + e_shnum * e_shentsize) when available
    # and validate the SquashFS v4.0 superblock so false "hsqs" bytes in ELF text are skipped.
    import struct

    file_size = os.path.getsize(path)
    with open(path, "rb") as f:
        hdr = f.read(64)
        if len(hdr) >= 64 and hdr[:4] == b"\x7fELF" and hdr[4] == 2:
            e_shoff = struct.unpack_from("<Q", hdr, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from("<HH", hdr, 58)
            elf_end = e_shoff + e_shnum * e_shentsize
            if 4096 <= elf_end < file_size:
                f.seek(elf_end)
                sb = f.read(96)
                if _valid_sqfs_v4(sb, elf_end, file_size):
                    return elf_end
                if sb[:6] == b"DWARFS":
                    raise RuntimeError("AppImage uses DwarFS payload (not SquashFS)")
        f.seek(0)
        head = f.read(min(file_size, 32 << 20))
    idx = 0
    while True:
        idx = head.find(b"hsqs", idx)
        if idx < 0:
            if b"DWARFS" in head[: min(len(head), 4 << 20)]:
                raise RuntimeError("AppImage uses DwarFS payload (not SquashFS)")
            raise RuntimeError("squashfs v4.0 superblock not found in AppImage header")
        if _valid_sqfs_v4(head[idx : idx + 96], idx, file_size):
            return idx
        idx += 4


def safe_extract(archive_path: str, dst: str) -> None:
    low = archive_path.lower()
    if low.endswith(".deb"):
        proc = subprocess.run(
            ["dpkg-deb", "-x", archive_path, dst],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode != 0 or not os.listdir(dst):
            raise RuntimeError(f"dpkg-deb -x failed (rc={proc.returncode}): {proc.stderr[:200]}")
        return
    if low.endswith(".appimage"):
        off = find_squashfs_offset(archive_path)
        proc = subprocess.run(
            ["unsquashfs", "-no-progress", "-f", "-o", str(off), "-d", dst, archive_path],
            capture_output=True,
            text=True,
            timeout=180,
        )
        # unsquashfs can return non-zero on symlink/device warnings under WSL1; accept if files were extracted.
        if not os.listdir(dst):
            raise RuntimeError(f"unsquashfs failed (rc={proc.returncode}): {proc.stderr[:200]}")
        return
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
                if not (member.isfile() or member.isdir()):
                    continue
                target = os.path.abspath(os.path.join(dst, member.name))
                if not target.startswith(os.path.abspath(dst) + os.sep) and target != os.path.abspath(dst):
                    continue
                try:
                    tf.extract(member, dst, filter="data")
                except TypeError:
                    tf.extract(member, dst)


def find_root_dir(extracted: str) -> str:
    # Check standard .deb install roots (opt/<App>, usr/lib/<app>, usr/share/<app>)
    for sub in ("opt", "usr/lib", "usr/share"):
        p = os.path.join(extracted, sub)
        if os.path.isdir(p):
            for name in os.listdir(p):
                cand = os.path.join(p, name)
                if os.path.isdir(cand) and os.path.isdir(os.path.join(cand, "resources")):
                    return cand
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
        "platform": meta["platform"],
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
    ap.add_argument("--max-apps", type=int, default=30)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    results = []
    skipped = []
    for repo in CANDIDATE_REPOS:
        if len(results) >= args.max_apps:
            break
        meta = discover_asset(repo)
        if not meta:
            skipped.append({"repo": repo, "reason": "no matching tar.gz/zip/AppImage release asset"})
            continue
        print(f"[{len(results)+1}/{args.max_apps}] {repo} {meta['tag']} ({meta['platform']}, {meta['asset']}, {round(meta['sizeBytes']/1e6,1)} MB)...", flush=True)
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
                    print(f"  SKIP {repo}: no fuse wire or app.asar", flush=True)
                    continue
                row = summarize_result(meta, sha, scan)
                results.append(row)
                print(
                    f"  OK plat={row['platform']} electron={row['electronVersion'] or '?'} "
                    f"RunAsNode={row['fuses']['RunAsNode']} "
                    f"NODE_OPT={row['fuses']['EnableNodeOptionsEnvironmentVariable']} "
                    f"Inspect={row['fuses']['EnableNodeCliInspectArguments']} "
                    f"AsarInt={row['fuses']['EnableEmbeddedAsarIntegrityValidation']} "
                    f"OnlyAsar={row['fuses']['OnlyLoadAppFromAsar']} "
                    f"Cookie={row['fuses']['EnableCookieEncryption']}",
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
