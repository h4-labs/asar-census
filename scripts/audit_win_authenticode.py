#!/usr/bin/env python3
"""Offline Windows PE Authenticode & Cross-OS Code-Signing Parity Audit.

Reads the 44-app inventory from docs/parity_3os_2026-12.json, downloads each official
Windows release archive from GitHub Releases, verifies SHA-256, unpacks offline via
zipfile / 7z (NEVER executing any binary), inspects PE IMAGE_DIRECTORY_ENTRY_SECURITY
(DataDirectory[4]) directly in Python + OpenSSL (pkcs7/cms/x509) on BOTH outer NSIS/
portable installer (when .exe) and unpacked main Electron app PE executable, and
cross-references macOS LC_CODE_SIGNATURE data from docs/macos_codesign_2026-12.json.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from audit_3os_parity import download_sha256, safe_extract_archive  # noqa: E402

FUSE_SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002


def parse_pe_security_dir(data: bytes) -> list[bytes]:
    """Return raw PKCS#7/CMS DER blobs from PE IMAGE_DIRECTORY_ENTRY_SECURITY."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return []
    _machine, _nsecs, _ts, _sym, _nsym, opt_sz, _chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt_off = pe_off + 24
    if opt_off + 2 > len(data) or opt_off + opt_sz > len(data):
        return []
    (magic,) = struct.unpack_from("<H", data, opt_off)
    if magic == 0x10B:  # PE32
        dd_off = opt_off + 96
        num_dd_off = opt_off + 92
    elif magic == 0x20B:  # PE32+
        dd_off = opt_off + 112
        num_dd_off = opt_off + 108
    else:
        return []
    if num_dd_off + 4 > len(data):
        return []
    (num_dd,) = struct.unpack_from("<I", data, num_dd_off)
    if num_dd < 5 or dd_off + 5 * 8 > len(data):
        return []
    sec_off, sec_sz = struct.unpack_from("<II", data, dd_off + 4 * 8)
    if sec_off == 0 or sec_sz < 8 or sec_off + sec_sz > len(data):
        return []

    blobs: list[bytes] = []
    pos = sec_off
    end = sec_off + sec_sz
    while pos + 8 <= end:
        dw_len, _w_rev, w_type = struct.unpack_from("<IHH", data, pos)
        if dw_len < 8 or pos + dw_len > end:
            break
        if w_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA:
            blobs.append(data[pos + 8 : pos + dw_len])
        pos += (dw_len + 7) & ~7
    return blobs


def _parse_x509_pem(pem: bytes) -> dict:
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-ext", "basicConstraints"],
        input=pem,
        capture_output=True,
        timeout=15,
        check=False,
    )
    txt = proc.stdout.decode("utf-8", errors="replace")
    subj = iss = nb = na = ""
    is_ca = False
    for line in txt.splitlines():
        ls = line.strip()
        if ls.startswith("subject="):
            subj = ls[8:].strip()
        elif ls.startswith("issuer="):
            iss = ls[7:].strip()
        elif ls.startswith("notBefore="):
            nb = ls[10:].strip()
        elif ls.startswith("notAfter="):
            na = ls[9:].strip()
        elif "CA:TRUE" in ls:
            is_ca = True
    return {"subject": subj, "issuer": iss, "notBefore": nb, "notAfter": na, "isCA": is_ca}


def _extract_cn(dn: str) -> str:
    m = re.search(r"CN\s*=\s*([^,/]+)", dn)
    return m.group(1).strip() if m else dn[:80]


def inspect_authenticode_file(path: str) -> dict:
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return {"isPE": False, "signed": False}
    blobs = parse_pe_security_dir(data)
    if not blobs:
        return {"isPE": True, "signed": False, "sigCount": 0, "digestAlgs": []}

    digests: list[str] = []
    leaf_info: dict = {}
    has_timestamp = False
    has_nested = False
    for der in blobs:
        p7 = subprocess.run(
            ["openssl", "pkcs7", "-inform", "DER", "-print", "-noout"],
            input=der,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if p7.returncode != 0:
            continue
        p7_txt = p7.stdout.decode("utf-8", "replace")
        in_md_algs = False
        for line in p7_txt.splitlines():
            ls = line.strip()
            if ls.startswith("md_algs:") or ls.startswith("digest_alg:"):
                in_md_algs = True
                continue
            if in_md_algs:
                m = re.match(r"algorithm:\s*([^\s(]+)", ls)
                if m:
                    alg = m.group(1).lower()
                    if "sha256" in alg:
                        digests.append("sha256")
                    elif "sha1" in alg:
                        digests.append("sha1")
                    elif "sha384" in alg:
                        digests.append("sha384")
                    elif "sha512" in alg:
                        digests.append("sha512")
                    else:
                        digests.append(alg)
                    in_md_algs = False
                elif ls and not ls.startswith("parameter:") and not ls.startswith("X509_ALGOR"):
                    in_md_algs = False
        if any(oid in p7_txt for oid in ("1.3.6.1.4.1.311.3.3.1", "1.2.840.113549.1.9.16.2.14", "1.2.840.113549.1.9.6", "countersignature")):
            has_timestamp = True
        if "1.3.6.1.4.1.311.2.4.1" in p7_txt:
            has_nested = True
            p_asn = subprocess.run(["openssl", "asn1parse", "-inform", "DER"], input=der, capture_output=True, timeout=15, check=False)
            alines = p_asn.stdout.decode("utf-8", "replace").splitlines()
            for ai, aln in enumerate(alines):
                if "1.3.6.1.4.1.311.2.4.1" in aln:
                    for aj in range(ai + 1, min(ai + 6, len(alines))):
                        nm = re.search(r"^\s*(\d+):d=\d+\s+hl=(\d+)\s+l=\s*(\d+)\s+cons:\s+SEQUENCE", alines[aj])
                        if nm:
                            noff, nhl, nl = int(nm.group(1)), int(nm.group(2)), int(nm.group(3))
                            nb = der[noff : noff + nhl + nl]
                            p2 = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-print", "-noout"], input=nb, capture_output=True, timeout=15, check=False)
                            if p2.returncode == 0:
                                t2 = p2.stdout.decode("utf-8", "replace")
                                if any(oid in t2 for oid in ("1.3.6.1.4.1.311.3.3.1", "1.2.840.113549.1.9.16.2.14", "1.2.840.113549.1.9.6", "countersignature")):
                                    has_timestamp = True
                            break

        if not leaf_info:
            pk = subprocess.run(
                ["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
                input=der,
                capture_output=True,
                timeout=15,
                check=False,
            )
            pems = re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pk.stdout, re.S)
            certs = [_parse_x509_pem(p) for p in pems]
            # Prefer non-CA, non-TSA signer leaf cert.
            for c in certs:
                low_s = c["subject"].lower()
                if c["isCA"]:
                    continue
                if any(t in low_s for t in ("timestamp", "time stamp", "tsa ")):
                    has_timestamp = True
                    continue
                leaf_info = c
                break
            if not leaf_info and certs:
                leaf_info = certs[0]

    subj = leaf_info.get("subject", "")
    iss = leaf_info.get("issuer", "")
    self_signed = bool(subj and subj == iss)
    return {
        "isPE": True,
        "signed": True,
        "sigCount": len(blobs),
        "digestAlgs": sorted(set(digests)),
        "hasSha1": "sha1" in digests,
        "hasTimestamp": has_timestamp,
        "hasNestedSig": has_nested,
        "selfSigned": self_signed,
        "signerCN": _extract_cn(subj) if subj else "",
        "issuerCN": _extract_cn(iss) if iss else "",
        "notBefore": leaf_info.get("notBefore", ""),
        "notAfter": leaf_info.get("notAfter", ""),
    }


def _file_contains_fuse_sentinel(path: str) -> bool:
    overlap = len(FUSE_SENTINEL)
    tail = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(4 << 20)
            if not chunk:
                break
            buf = tail + chunk
            if FUSE_SENTINEL in buf:
                return True
            tail = buf[-overlap:]
    return False


def find_main_electron_exe(ext_dir: str, outer_exe: str = "") -> str | None:
    cands: list[tuple[int, str]] = []
    outer_abs = os.path.abspath(outer_exe) if outer_exe else ""
    for root, _, files in os.walk(ext_dir):
        for fn in files:
            low = fn.lower()
            if not low.endswith(".exe"):
                continue
            if any(skip in low for skip in ("uninstall", "elevate.exe", "squirrel.exe", "update.exe", "createdump", "vc_redist")):
                continue
            p = os.path.join(root, fn)
            if outer_abs and os.path.abspath(p) == outer_abs:
                continue
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            if sz < 50_000_000:
                continue
            cands.append((sz, p))
    cands.sort(reverse=True)
    for _sz, p in cands:
        if _file_contains_fuse_sentinel(p):
            return p
    return cands[0][1] if cands else None


def self_test() -> None:
    # Build minimal PE32+ with empty security directory (unsigned) -> must parse isPE=True, signed=False.
    pe = bytearray(0x200)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 0, 0, 0, 0, 0xF0, 0)
    struct.pack_into("<H", pe, 0x98, 0x20B)
    struct.pack_into("<I", pe, 0x98 + 108, 16)
    assert parse_pe_security_dir(bytes(pe)) == []

    # Attach fake WIN_CERTIFICATE PKCS_SIGNED_DATA entry at 0x1A0.
    fake_der = b"\x30\x03\x02\x01\x05"
    ent = struct.pack("<IHH", 8 + len(fake_der), 0x0200, WIN_CERT_TYPE_PKCS_SIGNED_DATA) + fake_der
    pe[0x1A0 : 0x1A0 + len(ent)] = ent
    struct.pack_into("<II", pe, 0x98 + 112 + 4 * 8, 0x1A0, len(ent))
    got = parse_pe_security_dir(bytes(pe))
    assert got == [fake_der], got
    print("self-test OK")


def _asset_url(repo: str, tag: str, asset: str) -> str:
    return f"https://github.com/{repo}/releases/download/{urllib.parse.quote(tag, safe='')}/{urllib.parse.quote(asset, safe='')}"


def write_markdown(doc: dict, out_md: str) -> None:
    rows = doc["results"]
    n = len(rows)
    app_signed = sum(1 for r in rows if r["appPE"].get("signed"))
    inst_rows = [r for r in rows if r.get("installerPE")]
    inst_signed = sum(1 for r in inst_rows if r["installerPE"].get("signed"))
    self_sig = sum(1 for r in rows if r["appPE"].get("selfSigned"))
    dual_nested = sum(1 for r in rows if r["appPE"].get("hasSha1") and r["appPE"].get("hasNestedSig"))
    sha1_only = sum(1 for r in rows if r["appPE"].get("signed") and r["appPE"].get("digestAlgs") == ["sha1"] and not r["appPE"].get("hasNestedSig"))
    ts_cnt = sum(1 for r in rows if r["appPE"].get("hasTimestamp"))
    inst_only = sum(1 for r in inst_rows if r["installerPE"].get("signed") and not r["appPE"].get("signed"))
    both_signed = sum(1 for r in rows if r["appPE"].get("signed") and r.get("macos", {}).get("signedAll") and not r.get("macos", {}).get("adhocAny"))
    win_only = sum(1 for r in rows if r["appPE"].get("signed") and (not r.get("macos", {}).get("signedAll") or r.get("macos", {}).get("adhocAny")))
    mac_only = sum(1 for r in rows if not r["appPE"].get("signed") and r.get("macos", {}).get("signedAll") and not r.get("macos", {}).get("adhocAny"))
    neither = sum(1 for r in rows if not r["appPE"].get("signed") and (not r.get("macos", {}).get("signedAll") or r.get("macos", {}).get("adhocAny")))

    lines = [
        f"# Windows PE Authenticode & Cross-OS Code-Signing Parity Audit ({n} Apps, 2026-12)",
        "",
        f"Generated `{doc['generatedAt']}` from official GitHub Release Windows archives matching `docs/parity_3os_2026-12.json`, cross-referenced with macOS `LC_CODE_SIGNATURE` results from `docs/macos_codesign_2026-12.json`. All archives were unpacked strictly offline with Python `zipfile` / `7z` and inspected with Python `struct` + `openssl` (zero downloaded binaries executed; every archive deleted immediately).",
        "",
        "## Summary",
        "",
        f"- **Apps audited:** `{n}`",
        f"- **Main Windows Electron `.exe` Authenticode-signed:** `{app_signed}/{n}` ({app_signed * 100 / n:.1f}%)" if n else "- **Apps audited:** `0`",
        f"- **Timestamped main `.exe` signatures:** `{ts_cnt}/{app_signed}`",
        f"- **Outer installer `.exe` signed (among `.exe` installers):** `{inst_signed}/{len(inst_rows)}`",
        f"- **Installer-only signing gap (signed installer, unsigned app `.exe`):** `{inst_only}/{len(inst_rows)}`",
        f"- **Self-signed main `.exe`:** `{self_sig}/{n}`",
        f"- **SHA-1-only main `.exe` signatures:** `{sha1_only}/{n}`",
        f"- **Dual-signed (legacy SHA-1 primary + nested SHA-256 `1.3.6.1.4.1.311.2.4.1`):** `{dual_nested}/{n}`",
        f"- **Cross-OS signing parity (Windows Authenticode vs macOS Developer ID):**",
        f"  - Signed on **both** Windows & macOS: `{both_signed}/{n}`",
        f"  - Signed on **macOS only** (unsigned Windows `.exe`): `{mac_only}/{n}`",
        f"  - Signed on **Windows only** (unsigned or ad-hoc macOS): `{win_only}/{n}`",
        f"  - Unsigned / ad-hoc on **both**: `{neither}/{n}`",
        "",
        "## Interpretation Notes",
        "",
        "- `signed=True` here checks for an embedded PE Authenticode `WIN_CERT_TYPE_PKCS_SIGNED_DATA` table and extracts leaf certificate metadata via `openssl`; it does **not** perform Windows SmartScreen/online CRL/OCSP trust-chain verification.",
        "- Unpacking `.exe` installers separates whether the **outer installer** and the **installed main Electron executable** are both signed (an installer-only signature leaves the installed runtime executable unsigned — e.g. `RSSNext/Folo desktop/v1.19.0`, where `Folo-1.19.0-windows-x64.exe` is signed by `SignPath Foundation` while `Folo.exe` inside carries zero `WIN_CERTIFICATE` blobs).",
        "- `vercel/hyper v3.4.1` uses legacy dual-signing: primary `md_algs` is `sha1` with a nested `1.3.6.1.4.1.311.2.4.1` SHA-256 signature and timestamp (not SHA-1-only).",
        "",
        "## Per-App Matrix",
        "",
        "| Repository | Tag (W) | App PE Signed | Installer Signed | Digest | Signer CN | macOS Signing | W `AsarInt` |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in sorted(rows, key=lambda x: (bool(x["appPE"].get("signed")), x["repo"].lower())):
        ap = r["appPE"]
        ip = r.get("installerPE")
        m = r.get("macos") or {}
        app_s = "self-signed" if ap.get("selfSigned") else ("yes" if ap.get("signed") else "NO")
        inst_s = ("yes" if ip.get("signed") else "NO") if ip else f"n/a ({r.get('kind', 'zip')})"
        dig_s = ",".join(ap.get("digestAlgs") or []) or "-"
        if ap.get("hasSha1") and ap.get("hasNestedSig"):
            dig_s = "sha1+nested-sha256"
        cn_s = (ap.get("signerCN") or "-").replace("|", "/")[:38]
        mac_s = "ad-hoc" if m.get("adhocAny") else ("yes (HR)" if m.get("hardenedRuntimeAll") else ("yes" if m.get("signedAll") else "NO"))
        ai_s = "ON" if r.get("winAsarInt") == "ENABLED" else ("OFF" if r.get("winAsarInt") == "DISABLED" else "N/A")
        lines.append(f"| `{r['repo']}` | `{r['winTag']}` | {app_s} | {inst_s} | `{dig_s}` | {cn_s} | {mac_s} | {ai_s} |")
    lines.append("")
    with open(out_md, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--parity-json", default="docs/parity_3os_2026-12.json")
    ap.add_argument("--macos-cs-json", default="docs/macos_codesign_2026-12.json")
    ap.add_argument("--out-json", default="docs/win_authenticode_2026-12.json")
    ap.add_argument("--out-md", default="docs/win-authenticode-2026-12.md")
    ap.add_argument("--only", default="")
    ap.add_argument("--rebuild-md-only", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return 0
    if args.rebuild_md_only:
        doc = json.load(open(args.out_json, "r", encoding="utf-8"))
        write_markdown(doc, args.out_md)
        print(f"rebuilt {args.out_md} ({len(doc['results'])} apps)")
        return 0

    parity = json.load(open(args.parity_json, "r", encoding="utf-8"))["results"]
    mac_cs = {}
    if os.path.isfile(args.macos_cs_json):
        for mr in json.load(open(args.macos_cs_json, "r", encoding="utf-8"))["results"]:
            mac_cs[mr["repo"].lower()] = mr.get("main", {})

    if args.only:
        want = {x.strip().lower() for x in args.only.split(",") if x.strip()}
        parity = [p for p in parity if p["repo"].lower() in want]

    results = []
    skipped = []
    for idx, entry in enumerate(parity, 1):
        repo = entry["repo"]
        w = entry["windows"]
        tag, asset, kind = w["tag"], w["asset"], w.get("kind", "zip")
        url = _asset_url(repo, tag, asset)
        print(f"[{idx}/{len(parity)}] {repo} {tag} ({w.get('sizeMB', '?')} MB, {kind}) ...", flush=True)
        with tempfile.TemporaryDirectory(prefix="asar-win-sig-") as td:
            arc = os.path.join(td, asset)
            ext = os.path.join(td, "ext")
            os.makedirs(ext, exist_ok=True)
            try:
                sha = download_sha256(url, arc)
                inst_pe = inspect_authenticode_file(arc) if kind == "exe" else None
                safe_extract_archive(arc, ext, kind)
                main_exe = find_main_electron_exe(ext, arc if kind == "exe" else "")
                if not main_exe:
                    skipped.append({"repo": repo, "tag": tag, "asset": asset, "reason": "main Electron .exe not found"})
                    print("  SKIP: main Electron .exe not found", flush=True)
                    continue
                app_pe = inspect_authenticode_file(main_exe)
                app_pe["exeName"] = os.path.basename(main_exe)
                mc = mac_cs.get(repo.lower(), {})
                row = {
                    "repo": repo,
                    "winTag": tag,
                    "asset": asset,
                    "kind": kind,
                    "sha256": sha,
                    "matchesParitySha256": (sha == w.get("sha256", "")),
                    "electronVersion": w.get("electronVersion", ""),
                    "winGrade": w.get("grade", ""),
                    "winAsarInt": (w.get("fuses") or {}).get("EnableEmbeddedAsarIntegrityValidation", "N/A"),
                    "installerPE": inst_pe,
                    "appPE": app_pe,
                    "macos": {
                        "signedAll": bool(mc.get("signedAll")),
                        "adhocAny": bool(mc.get("adhocAny")),
                        "hardenedRuntimeAll": bool(mc.get("hardenedRuntimeAll")),
                        "teamIds": list(mc.get("teamIds") or []),
                    },
                }
                results.append(row)
                print(
                    f"  OK app={app_pe['exeName']} signed={app_pe['signed']} dig={app_pe.get('digestAlgs')} "
                    f"cn={app_pe.get('signerCN','')} inst={(inst_pe or {}).get('signed','n/a')} "
                    f"macHR={row['macos']['hardenedRuntimeAll']} shaMatch={row['matchesParitySha256']}",
                    flush=True,
                )
            except Exception as exc:
                skipped.append({"repo": repo, "tag": tag, "asset": asset, "reason": str(exc)[:160]})
                print(f"  SKIP: {exc}", flush=True)

    doc = {
        "generatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sourceInventory": args.parity_json,
        "appsAudited": len(results),
        "skipped": skipped,
        "results": results,
    }
    if not args.only:
        with open(args.out_json, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
        write_markdown(doc, args.out_md)
        print(f"wrote {args.out_json} and {args.out_md} ({len(results)} audited, {len(skipped)} skipped)")
    else:
        print(json.dumps(doc, indent=2)[:2000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
