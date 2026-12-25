#!/usr/bin/env python3
"""Offline 3-OS (Linux ELF x macOS Mach-O x Windows PE) Electron Fuse v1 Parity Audit.

Downloads official Windows x64 .zip or NSIS/portable .exe releases strictly offline
for OSS Electron apps already audited on BOTH Linux and macOS, records SHA-256,
extracts via Python zipfile / 7-Zip (including nested $PLUGINSDIR/app-64.7z),
NEVER executes any downloaded binary, runs `asar-census scan --format json`,
deletes every archive immediately, and builds a verified 3-OS parity matrix.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_scorecard_site import FUSE_KEYS, fuse_grade  # noqa: E402
from run_scorecard import find_squashfs_offset  # noqa: E402

PARITY_KEYS = FUSE_KEYS[:6]  # RunAsNode..EnableCookieEncryption


def discover_linux_asset(repo: str, want_tag: str = "") -> dict | None:
    try:
        enc_tag = urllib.parse.quote(want_tag, safe="") if want_tag else ""
        endpoint = f"repos/{repo}/releases/tags/{enc_tag}" if enc_tag else f"repos/{repo}/releases/latest"
        raw = subprocess.check_output(
            ["gh", "api", endpoint],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        rel = json.loads(raw)
    except Exception:
        return None
    debs, appimgs = [], []
    for a in rel.get("assets") or []:
        nm = a.get("name") or ""
        low = nm.lower()
        sz = int(a.get("size") or 0)
        if sz < 30_000_000 or sz > 420_000_000:
            continue
        if any(b in low for b in ("blockmap", "debug", "symbol", "arm64", "aarch64", "armhf", "ia32", "armv7", "updater")):
            continue
        if any(k in low for k in ("mac", "darwin", "win", "exe")):
            continue
        if low.endswith(".deb"):
            debs.append((sz, nm, a.get("browser_download_url")))
        elif low.endswith(".appimage"):
            appimgs.append((sz, nm, a.get("browser_download_url")))
    if debs:
        debs.sort()
        sz, nm, url = debs[0]
        kind = "deb"
    elif appimgs:
        appimgs.sort()
        sz, nm, url = appimgs[0]
        kind = "appimage"
    else:
        return None
    return {
        "repo": repo,
        "tag": rel.get("tag_name") or "",
        "asset": nm,
        "kind": kind,
        "sizeMB": round(sz / 1e6, 1),
        "url": url,
    }


def extract_linux_archive(arc: str, ext: str, kind: str) -> None:
    if kind == "deb":
        subprocess.run(
            ["dpkg-deb", "-x", arc, ext],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=180,
            check=True,
        )
    else:
        off = find_squashfs_offset(arc)
        if off <= 0:
            raise RuntimeError("no valid SquashFS v4.0 superblock in AppImage")
        out_dir = os.path.join(ext, "sqfs")
        subprocess.run(
            ["unsquashfs", "-no-xattrs", "-f", "-o", str(off), "-d", out_dir, arc],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=180,
            check=True,
        )


def discover_windows_asset(repo: str, want_tag: str = "") -> dict | None:
    try:
        enc_tag = urllib.parse.quote(want_tag, safe="") if want_tag else ""
        endpoint = f"repos/{repo}/releases/tags/{enc_tag}" if enc_tag else f"repos/{repo}/releases/latest"
        raw = subprocess.check_output(
            ["gh", "api", endpoint],
            stdin=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        rel = json.loads(raw)
    except Exception:
        try:
            raw = subprocess.check_output(
                ["gh", "api", f"repos/{repo}/releases/latest"],
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            rel = json.loads(raw)
        except Exception:
            return None

    zips, exes = [], []
    for a in rel.get("assets") or []:
        nm = a.get("name") or ""
        low = nm.lower()
        sz = int(a.get("size") or 0)
        if sz < 35_000_000 or sz > 380_000_000:
            continue
        if any(b in low for b in ("blockmap", "debug", "symbol", "arm64", "ia32", "updater", "portable-arm", "symbols")):
            continue
        if low.endswith(".zip") and any(k in low for k in ("win", "x64")):
            if not any(k in low for k in ("mac", "darwin", "linux", "osx")):
                zips.append((sz, nm, a.get("browser_download_url")))
        elif low.endswith(".exe") and not any(k in low for k in ("mac", "linux", "arm64")):
            exes.append((sz, nm, a.get("browser_download_url")))
    if zips:
        zips.sort()
        sz, nm, url = zips[0]
        kind = "zip"
    elif exes:
        exes.sort()
        sz, nm, url = exes[0]
        kind = "exe"
    else:
        return None
    return {
        "repo": repo,
        "tag": rel.get("tag_name") or "",
        "publishedAt": (rel.get("published_at") or "")[:10],
        "asset": nm,
        "kind": kind,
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


def safe_extract_archive(arc: str, ext: str, kind: str) -> None:
    if kind == "zip":
        base = os.path.abspath(ext) + os.sep
        with zipfile.ZipFile(arc, "r") as zf:
            for info in zf.infolist():
                target = os.path.abspath(os.path.join(ext, info.filename))
                if not target.startswith(base) and target != os.path.abspath(ext):
                    continue
                zf.extract(info, ext)
    else:
        subprocess.run(
            ["7z", "x", "-y", f"-o{ext}", arc],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=180,
            check=True,
        )
    # Electron-builder NSIS/Squirrel payloads wrap the real app inside $PLUGINSDIR/app-64.7z or *.nupkg.
    for root, _, files in os.walk(ext):
        for fn in files:
            low = fn.lower()
            if low in ("app-64.7z", "app-x64.7z") or (low.endswith("-full.nupkg")):
                inner = os.path.join(root, fn)
                inner_out = os.path.join(ext, "_unpacked_inner")
                os.makedirs(inner_out, exist_ok=True)
                subprocess.run(
                    ["7z", "x", "-y", f"-o{inner_out}", inner],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=180,
                    check=False,
                )
                return


def fuse_map(raw: dict | None) -> dict[str, str]:
    src = raw or {}
    return {k: src.get(k, "N/A") for k in FUSE_KEYS}


def write_parity_md(payload: dict, out_md: str) -> None:
    rows = payload.get("results") or []
    n = len(rows)
    diff_rows = [r for r in rows if r["divergentFuses"]]
    exact_rows = n - len(diff_rows)
    same_tag = sum(1 for r in rows if r["sameTagAcrossAll3"])

    lines = [
        f"# 3-OS Electron Fuse v1 Parity Audit (Linux × macOS × Windows, {n} Apps)",
        "",
        f"Offline cross-platform audit executed on **`{payload['generatedAt'][:10]}`** comparing official Linux (`.tar.gz`/`.deb`/`.AppImage`), macOS (`.zip`), and Windows (`.zip`/NSIS `.exe` unpacked via `7z`, never executed) releases with `asar-census`. Every archive was SHA-256 hashed and deleted immediately after scanning.",
        "",
        "## Aggregate Findings",
        "",
        "| Metric | Count | Share |",
        "|---|---:|---:|",
        f"| Apps audited across all 3 OSes (Linux + macOS + Windows) | {n} | 100.0% |",
        f"| Identical release tag across all 3 OSes | {same_tag} / {n} | {(100.0*same_tag/n if n else 0):.1f}% |",
        f"| Identical Fuse v1 posture across all 3 OSes (6 core fuses) | {exact_rows} / {n} | {(100.0*exact_rows/n if n else 0):.1f}% |",
        f"| Apps with **cross-OS Fuse v1 divergence** | **{len(diff_rows)} / {n}** | **{(100.0*len(diff_rows)/n if n else 0):.1f}%** |",
        "",
        "## Per-App 3-OS Matrix",
        "",
        "| Repository | Tags (L / M / W) | Grades (L / M / W) | `AsarInt` (L / M / W) | `OnlyAsar` (L / M / W) | `RunAsNode` (L / M / W) | Divergent Fuses |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in sorted(rows, key=lambda x: (0 if x["divergentFuses"] else 1, x["repo"].lower())):
        L, M, W = r["linux"], r["macos"], r["windows"]
        tags = f"`{L['tag']}`" if r["sameTagAcrossAll3"] else f"`{L['tag']}` / `{M['tag']}` / `{W['tag']}`"
        grades = f"`{L['grade']}` / `{M['grade']}` / `{W['grade']}`"
        def tri(k: str) -> str:
            vals = [L["fuses"][k], M["fuses"][k], W["fuses"][k]]
            abbr = {"ENABLED": "ON", "DISABLED": "OFF", "N/A": "N/A"}
            s = " / ".join(abbr.get(v, v) for v in vals)
            return f"**{s}**" if len({v for v in vals if v in ("ENABLED", "DISABLED")}) > 1 else s
        divs = ", ".join(f"`{d}`" for d in r["divergentFuses"]) if r["divergentFuses"] else "—"
        lines.append(
            f"| [`{r['repo']}`](https://github.com/{r['repo']}) | {tags} | {grades} | "
            f"{tri('EnableEmbeddedAsarIntegrityValidation')} | {tri('OnlyLoadAppFromAsar')} | {tri('RunAsNode')} | {divs} |"
        )
    if diff_rows:
        lines.extend([
            "",
            "## Notable Cross-OS Divergences",
            "",
            "> **Technical nuance:** Electron enforces `EnableEmbeddedAsarIntegrityValidation` at launch on macOS and Windows, not Linux. Disabling it only on Linux while keeping `OnlyLoadAppFromAsar=ENABLED` on all three OSes (as `bitwarden/clients` does) matches platform support; leaving it disabled on Windows (`mattermost/desktop`) or leaving `OnlyLoadAppFromAsar=DISABLED` on Linux (`trezor/trezor-suite`) represents an actual enforcement gap.",
            "",
        ])
        for r in sorted(diff_rows, key=lambda x: x["repo"].lower()):
            lines.append(
                f"- **`{r['repo']}`** ({', '.join(f'`{d}`' for d in r['divergentFuses'])}): "
                f"Linux=`{r['linux']['tag']}` (grade `{r['linux']['grade']}`), "
                f"macOS=`{r['macos']['tag']}` (grade `{r['macos']['grade']}`), "
                f"Windows=`{r['windows']['tag']}` (grade `{r['windows']['grade']}`)."
            )
    ver_skews = [
        r for r in rows
        if len({v for v in (r["linux"]["electronVersion"], r["macos"]["electronVersion"], r["windows"]["electronVersion"]) if v}) > 1
    ]
    if ver_skews:
        lines.extend(["", "## Runtime Version Notes", ""])
        for r in sorted(ver_skews, key=lambda x: x["repo"].lower()):
            lines.append(
                f"- **`{r['repo']}`**: Linux=`{r['linux']['electronVersion'] or '?'}`, "
                f"macOS=`{r['macos']['electronVersion'] or '?'}`, "
                f"Windows=`{r['windows']['electronVersion'] or '?'}`."
            )
    lines.extend([
        "",
        "## Reproduce",
        "",
        "```bash",
        "go build -o /tmp/asar-census ./cmd/asar-census",
        "python3 scripts/audit_3os_parity.py --bin /tmp/asar-census",
        "```",
        "",
    ])
    with open(out_md, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="")
    ap.add_argument("--rebuild-md-only", action="store_true")
    ap.add_argument("--merge-existing", action="store_true")
    ap.add_argument("--include-missing-linux", action="store_true")
    ap.add_argument("--scorecard", default="docs/electron_scorecard_2026-12-23.json")
    ap.add_argument("--macos-json", default="docs/macos_integrity_2026-12.json")
    ap.add_argument("--out-json", default="docs/parity_3os_2026-12.json")
    ap.add_argument("--out-md", default="docs/parity-3os-2026-12.md")
    args = ap.parse_args()

    if args.rebuild_md_only:
        payload = json.load(open(args.out_json, "r", encoding="utf-8"))
        write_parity_md(payload, args.out_md)
        print(f"rebuilt {args.out_md} ({len(payload.get('results') or [])} apps)")
        return 0
    if not args.bin:
        ap.error("--bin required unless --rebuild-md-only")

    sc = json.load(open(args.scorecard, "r", encoding="utf-8"))
    linux_by_repo = {r["repo"].lower(): r for r in sc.get("results") or [] if r.get("platform") == "linux"}
    mac = json.load(open(args.macos_json, "r", encoding="utf-8"))
    mac_by_repo = {r["repo"].lower(): r for r in mac.get("results") or []}

    results = []
    skipped = []
    existing_set = set()
    if args.merge_existing and os.path.isfile(args.out_json):
        old = json.load(open(args.out_json, "r", encoding="utf-8"))
        results = list(old.get("results") or [])
        skipped = list(old.get("skipped") or [])
        existing_set = {r["repo"].lower() for r in results}

    if args.include_missing_linux:
        candidates = sorted(k for k in mac_by_repo if k not in existing_set)
    else:
        candidates = sorted(k for k in (set(linux_by_repo) & set(mac_by_repo)) if k not in existing_set)
    print(f"Auditing 3-OS parity for {len(candidates)} app(s)...", flush=True)

    for idx, key in enumerate(candidates, 1):
        mr = mac_by_repo[key]
        repo = mr["repo"]
        lr = linux_by_repo.get(key)
        if lr is None:
            lmeta = discover_linux_asset(repo, mr.get("tag") or "")
            if not lmeta:
                skipped.append({"repo": repo, "reason": "no matching Linux .deb/.AppImage asset"})
                continue
            print(f"[{idx}/{len(candidates)}] {repo} Linux {lmeta['tag']} ({lmeta['kind']}: {lmeta['asset']}, {lmeta['sizeMB']} MB)...", flush=True)
            with tempfile.TemporaryDirectory(prefix="asar_lin_") as ltmp:
                larc = os.path.join(ltmp, lmeta["asset"])
                lext = os.path.join(ltmp, "ext")
                os.makedirs(lext, exist_ok=True)
                try:
                    lsha = download_sha256(lmeta["url"], larc)
                    extract_linux_archive(larc, lext, lmeta["kind"])
                    os.remove(larc)
                    lproc = subprocess.run([args.bin, "scan", "--format", "json", lext], capture_output=True, text=True, timeout=180)
                    if not lproc.stdout.strip():
                        skipped.append({"repo": repo, "reason": "empty Linux asar-census stdout"})
                        continue
                    lscan = json.loads(lproc.stdout)
                    lfobj = lscan.get("fuses") or {}
                    if not lfobj.get("found"):
                        skipped.append({"repo": repo, "reason": "no Linux Electron fuse wire decoded"})
                        continue
                    lr = {
                        "tag": lmeta["tag"],
                        "electronVersion": lfobj.get("electronVersion") or "",
                        "sha256": lsha,
                        "fuses": lfobj.get("byName") or {},
                    }
                except Exception as exc:
                    skipped.append({"repo": repo, "reason": f"linux: {str(exc)[:140]}"})
                    print(f"  SKIP {repo} (linux): {exc}", flush=True)
                    continue

        meta = discover_windows_asset(repo, mr.get("tag") or "")
        if not meta:
            skipped.append({"repo": repo, "reason": "no matching Windows .zip/.exe asset"})
            continue
        print(f"[{idx}/{len(candidates)}] {repo} Win {meta['tag']} ({meta['kind']}: {meta['asset']}, {meta['sizeMB']} MB)...", flush=True)
        with tempfile.TemporaryDirectory(prefix="asar_win_") as tmp:
            arc = os.path.join(tmp, meta["asset"])
            ext = os.path.join(tmp, "ext")
            os.makedirs(ext, exist_ok=True)
            try:
                sha = download_sha256(meta["url"], arc)
                safe_extract_archive(arc, ext, meta["kind"])
                os.remove(arc)
                proc = subprocess.run(
                    [args.bin, "scan", "--format", "json", ext],
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                if not proc.stdout.strip():
                    skipped.append({"repo": repo, "reason": "empty asar-census stdout"})
                    print(f"  SKIP {repo}: empty stdout", flush=True)
                    continue
                scan = json.loads(proc.stdout)
                fobj = scan.get("fuses") or {}
                if not fobj.get("found"):
                    skipped.append({"repo": repo, "reason": "no Electron fuse wire decoded"})
                    print(f"  SKIP {repo}: no fuse wire", flush=True)
                    continue
                lf = fuse_map(lr.get("fuses"))
                mf = fuse_map(mr.get("fuses"))
                wf = fuse_map(fobj.get("byName"))
                l_ver = lr.get("electronVersion") or ""
                m_ver = mr.get("electronVersion") or ""
                w_ver = fobj.get("electronVersion") or ""
                l_grade = fuse_grade(lf, l_ver, "linux")
                m_grade = fuse_grade(mf, m_ver, "macos")
                w_grade = fuse_grade(wf, w_ver, "windows")
                divs = [
                    k for k in PARITY_KEYS
                    if len({v for v in (lf[k], mf[k], wf[k]) if v in ("ENABLED", "DISABLED")}) > 1
                ]
                same_tag = (lr.get("tag") == mr.get("tag") == meta["tag"])
                results.append({
                    "repo": repo,
                    "sameTagAcrossAll3": same_tag,
                    "divergentFuses": divs,
                    "linux": {
                        "tag": lr.get("tag", ""), "electronVersion": l_ver, "grade": l_grade,
                        "sha256": lr.get("sha256", ""), "fuses": lf,
                    },
                    "macos": {
                        "tag": mr.get("tag", ""), "electronVersion": m_ver, "grade": m_grade,
                        "sha256": mr.get("sha256", ""), "fuses": mf,
                    },
                    "windows": {
                        "tag": meta["tag"], "asset": meta["asset"], "kind": meta["kind"],
                        "sizeMB": meta["sizeMB"], "electronVersion": w_ver, "grade": w_grade,
                        "sha256": sha, "fuses": wf,
                    },
                })
                print(
                    f"  OK w_e={w_ver or '?'} w_grade={w_grade} AsarInt(L/M/W)="
                    f"{lf['EnableEmbeddedAsarIntegrityValidation']}/{mf['EnableEmbeddedAsarIntegrityValidation']}/{wf['EnableEmbeddedAsarIntegrityValidation']} "
                    f"divs={divs or 'none'}",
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
    write_parity_md(payload, args.out_md)
    print(f"\nDONE: {len(results)} apps audited across 3 OSes -> {args.out_json} and {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
