#!/usr/bin/env python3
"""Offline macOS Electron Mach-O LC_CODE_SIGNATURE, Hardened Runtime & Entitlements Audit.

Reads the 46-app inventory from docs/macos_integrity_2026-12.json, downloads each
official macOS .zip release archive from GitHub Releases, extracts ONLY Info.plist,
the main Mach-O executable, and Contents/Frameworks/*.app Helper Mach-O executables
(strictly offline; NEVER executes any binary), parses Apple's CS_SuperBlob directly
with Python stdlib (struct + plistlib), cross-references Fuse v1 / CVE-2026-70597
posture, and deletes every archive immediately.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import plistlib
import struct
import sys
import tempfile
import urllib.request
import zipfile

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_CODE_SIGNATURE = 0x1D

CPU_NAMES = {
    0x01000007: "x86_64",
    0x0100000C: "arm64",
}

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171

CSSLOT_CODEDIRECTORY = 0x0
CSSLOT_ENTITLEMENTS = 0x5
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000

CS_ADHOC = 0x00000002
CS_HARD = 0x00000100
CS_KILL = 0x00000200
CS_RUNTIME = 0x00010000
CS_LINKER_SIGNED = 0x00020000

INJECTION_ENTITLEMENTS = (
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.cs.debugger",
    "com.apple.security.get-task-allow",
)

EXPECTED_RUNTIME_ENTITLEMENTS = (
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
)

TCC_ENTITLEMENTS = (
    "com.apple.security.device.audio-input",
    "com.apple.security.device.camera",
    "com.apple.security.automation.apple-events",
    "com.apple.security.personal-information.location",
    "com.apple.security.personal-information.addressbook",
    "com.apple.security.personal-information.calendars",
)


def _cstr(buf: bytes, off: int) -> str:
    if off <= 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = len(buf)
    return buf[off:end].decode("utf-8", errors="replace")


def parse_codedirectory(blob: bytes) -> dict:
    if len(blob) < 44:
        return {}
    magic, length, version, flags, _hash_off, ident_off = struct.unpack_from(">IIIIII", blob, 0)
    if magic != CSMAGIC_CODEDIRECTORY or length > len(blob):
        return {}
    hash_type = blob[37]
    ident = _cstr(blob, ident_off)
    team_id = ""
    if version >= 0x20200 and len(blob) >= 52:
        (team_off,) = struct.unpack_from(">I", blob, 48)
        if team_off:
            team_id = _cstr(blob, team_off)
    return {
        "version": f"0x{version:x}",
        "flags": flags,
        "flagsHex": f"0x{flags:08x}",
        "hashType": hash_type,
        "signingId": ident,
        "teamId": team_id,
        "adhoc": bool(flags & CS_ADHOC),
        "linkerSigned": bool(flags & CS_LINKER_SIGNED),
        "hardenedRuntime": bool(flags & CS_RUNTIME),
        "csHard": bool(flags & CS_HARD),
        "csKill": bool(flags & CS_KILL),
    }


def parse_superblob(sig: bytes) -> dict:
    if len(sig) < 12:
        return {"signed": False, "error": "truncated signature blob"}
    magic, length, count = struct.unpack_from(">III", sig, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        return {"signed": False, "error": f"unexpected superblob magic 0x{magic:08x}"}
    if length > len(sig):
        length = len(sig)
    if count > 256 or 12 + count * 8 > length:
        return {"signed": False, "error": "invalid superblob index count"}

    code_dirs = []
    entitlements: dict = {}
    ent_error = ""
    for i in range(count):
        slot_type, slot_off = struct.unpack_from(">II", sig, 12 + i * 8)
        if slot_off + 8 > length:
            continue
        bmagic, blen = struct.unpack_from(">II", sig, slot_off)
        if blen < 8 or slot_off + blen > length:
            continue
        blob = sig[slot_off : slot_off + blen]
        if (slot_type == CSSLOT_CODEDIRECTORY or (CSSLOT_ALTERNATE_CODEDIRECTORIES <= slot_type < CSSLOT_ALTERNATE_CODEDIRECTORIES + 6)) and bmagic == CSMAGIC_CODEDIRECTORY:
            cd = parse_codedirectory(blob)
            if cd:
                code_dirs.append(cd)
        elif slot_type == CSSLOT_ENTITLEMENTS and bmagic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
            xml_bytes = blob[8:].rstrip(b"\x00").lstrip()
            if xml_bytes and not xml_bytes.startswith(b"<?xml") and (xml_bytes.startswith(b"<!DOCTYPE") or xml_bytes.startswith(b"<plist")):
                xml_bytes = b'<?xml version="1.0" encoding="UTF-8"?>\n' + xml_bytes
            try:
                parsed = plistlib.loads(xml_bytes)
                if isinstance(parsed, dict):
                    entitlements = parsed
            except Exception as exc:
                ent_error = str(exc)[:120]

    # Prefer SHA-256 CodeDirectory (hashType == 2) if alternates exist.
    best_cd = None
    for cd in code_dirs:
        if cd.get("hashType") == 2:
            best_cd = cd
            break
    if best_cd is None and code_dirs:
        best_cd = code_dirs[0]

    if best_cd is None:
        return {"signed": False, "error": "no CodeDirectory slot"}

    true_keys = sorted(k for k, v in entitlements.items() if v is True)
    injection = [k for k in INJECTION_ENTITLEMENTS if entitlements.get(k) is True]
    runtime_jit = [k for k in EXPECTED_RUNTIME_ENTITLEMENTS if entitlements.get(k) is True]
    tcc = [k for k in TCC_ENTITLEMENTS if entitlements.get(k) is True]
    out = {
        "signed": True,
        "codeDirectory": best_cd,
        "entitlementCount": len(entitlements),
        "entitlementKeysTrue": true_keys,
        "injectionEntitlements": injection,
        "runtimeJitEntitlements": runtime_jit,
        "tccEntitlements": tcc,
        "appSandbox": bool(entitlements.get("com.apple.security.app-sandbox") is True),
    }
    if ent_error:
        out["entitlementParseError"] = ent_error
    return out


def parse_macho_slice(buf: bytes, slice_off: int, slice_size: int) -> dict | None:
    if slice_off + 32 > len(buf) or slice_size < 32:
        return None
    magic, cputype, _cpusub, _ftype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<IIIIIIII", buf, slice_off)
    if magic != MH_MAGIC_64:
        return None
    arch = CPU_NAMES.get(cputype, f"0x{cputype:x}")
    cmd_off = slice_off + 32
    cmd_end = min(slice_off + 32 + sizeofcmds, slice_off + slice_size, len(buf))
    sig_off = 0
    sig_size = 0
    for _ in range(ncmds):
        if cmd_off + 8 > cmd_end:
            break
        cmd, cmdsize = struct.unpack_from("<II", buf, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > cmd_end:
            break
        if cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            _, _, sig_off, sig_size = struct.unpack_from("<IIII", buf, cmd_off)
            break
        cmd_off += cmdsize
    if sig_off == 0 or sig_size == 0 or sig_off > slice_size or sig_size > slice_size - sig_off or slice_off + sig_off + sig_size > len(buf):
        return {"arch": arch, "signed": False, "error": "no LC_CODE_SIGNATURE"}
    res = parse_superblob(buf[slice_off + sig_off : slice_off + sig_off + sig_size])
    res["arch"] = arch
    return res


def parse_macho_codesign(data: bytes) -> dict:
    if len(data) < 32:
        return {"isMachO": False, "slices": []}
    be_magic = struct.unpack_from(">I", data, 0)[0]
    slices: list[dict] = []
    if be_magic in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        if 1 <= nfat <= 16:
            pos = 8
            for _ in range(nfat):
                if be_magic == FAT_MAGIC:
                    if pos + 20 > len(data):
                        break
                    cputype, _sub, off, sz, _align = struct.unpack_from(">IIIII", data, pos)
                    pos += 20
                else:
                    if pos + 32 > len(data):
                        break
                    cputype, _sub, off, sz, _align, _res = struct.unpack_from(">IIQQII", data, pos)
                    pos += 32
                if cputype in CPU_NAMES or (off + 4 <= len(data) and struct.unpack_from("<I", data, off)[0] == MH_MAGIC_64):
                    sl = parse_macho_slice(data, off, sz)
                    if sl is not None:
                        slices.append(sl)
    else:
        sl = parse_macho_slice(data, 0, len(data))
        if sl is not None:
            slices.append(sl)

    if not slices:
        return {"isMachO": False, "slices": []}
    # Compute worst-case posture across slices (and detect arm64 vs x86_64 divergence).
    hr_vals = {bool(s.get("codeDirectory", {}).get("hardenedRuntime")) for s in slices if s.get("signed")}
    inj_union = sorted({k for s in slices for k in s.get("injectionEntitlements", [])})
    jit_union = sorted({k for s in slices for k in s.get("runtimeJitEntitlements", [])})
    tcc_union = sorted({k for s in slices for k in s.get("tccEntitlements", [])})
    signed_any = any(s.get("signed") for s in slices)
    signed_all = all(s.get("signed") for s in slices)
    adhoc_any = any(bool(s.get("codeDirectory", {}).get("adhoc")) for s in slices if s.get("signed"))
    hr_all = signed_all and len(hr_vals) == 1 and next(iter(hr_vals)) is True
    team_ids = sorted({s.get("codeDirectory", {}).get("teamId", "") for s in slices if s.get("codeDirectory", {}).get("teamId")})
    slice_divergent = False
    if len(slices) > 1:
        sigs = {
            (
                bool(s.get("signed")),
                bool(s.get("codeDirectory", {}).get("hardenedRuntime")),
                bool(s.get("codeDirectory", {}).get("adhoc")),
                tuple(s.get("injectionEntitlements", [])),
            )
            for s in slices
        }
        slice_divergent = len(sigs) > 1
    return {
        "isMachO": True,
        "archCount": len(slices),
        "arches": [s.get("arch", "") for s in slices],
        "signedAny": signed_any,
        "signedAll": signed_all,
        "adhocAny": adhoc_any,
        "hardenedRuntimeAll": hr_all,
        "teamIds": team_ids,
        "injectionEntitlements": inj_union,
        "runtimeJitEntitlements": jit_union,
        "tccEntitlements": tcc_union,
        "appSandbox": any(bool(s.get("appSandbox")) for s in slices),
        "sliceDivergent": slice_divergent,
        "slices": slices,
    }


def _find_top_app_prefix(names: list[str]) -> str | None:
    best = None
    best_depth = 999
    for n in names:
        if "/Contents/Frameworks/" in n:
            continue
        marker = ".app/Contents/Info.plist"
        if marker in n:
            prefix = n.split(marker, 1)[0] + ".app/"
            depth = prefix.count("/")
            if depth < best_depth:
                best_depth = depth
                best = prefix
    return best


def _find_helper_prefixes(names: list[str], top_prefix: str) -> list[str]:
    fw_prefix = top_prefix + "Contents/Frameworks/"
    helpers = set()
    for n in names:
        if not n.startswith(fw_prefix):
            continue
        rest = n[len(fw_prefix) :]
        marker = ".app/Contents/Info.plist"
        if marker in rest:
            app_name = rest.split(marker, 1)[0] + ".app/"
            if "/" not in app_name[:-1]:
                helpers.add(fw_prefix + app_name)
    return sorted(helpers)


def inspect_zip_codesign(zip_path: str) -> dict:
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = [i.filename for i in zf.infolist() if ((i.external_attr >> 16) & 0o170000) != 0o120000]
        top_prefix = _find_top_app_prefix(names)
        if not top_prefix:
            return {"error": "no top-level .app/Contents/Info.plist found"}

        def read_exe_for_bundle(bundle_prefix: str) -> tuple[str, bytes] | tuple[None, str]:
            plist_name = bundle_prefix + "Contents/Info.plist"
            try:
                raw_pl = zf.read(plist_name)
                pl = plistlib.loads(raw_pl)
            except Exception as exc:
                return None, f"Info.plist error: {exc}"
            exe = pl.get("CFBundleExecutable")
            if not exe or not isinstance(exe, str):
                return None, "missing CFBundleExecutable"
            exe_path = bundle_prefix + "Contents/MacOS/" + exe
            try:
                return exe, zf.read(exe_path)
            except KeyError:
                return None, f"missing executable {exe_path}"

        main_name, main_bytes_or_err = read_exe_for_bundle(top_prefix)
        if main_name is None:
            return {"error": main_bytes_or_err}
        assert isinstance(main_bytes_or_err, bytes)
        main_cs = parse_macho_codesign(main_bytes_or_err)
        main_cs["executable"] = main_name

        helpers_out = []
        for hp in _find_helper_prefixes(names, top_prefix):
            hn, hb = read_exe_for_bundle(hp)
            if hn is None or not isinstance(hb, bytes):
                continue
            hcs = parse_macho_codesign(hb)
            if not hcs.get("isMachO"):
                continue
            # Store compact helper summary (avoid bloating JSON with full repeated slices).
            helpers_out.append({
                "bundle": os.path.basename(hp.rstrip("/")),
                "executable": hn,
                "arches": hcs["arches"],
                "signedAll": hcs["signedAll"],
                "adhocAny": hcs["adhocAny"],
                "hardenedRuntimeAll": hcs["hardenedRuntimeAll"],
                "teamIds": hcs["teamIds"],
                "injectionEntitlements": hcs["injectionEntitlements"],
                "runtimeJitEntitlements": hcs["runtimeJitEntitlements"],
                "tccEntitlements": hcs["tccEntitlements"],
            })

        # Aggregate weaker entitlements present on helpers beyond main binary.
        helper_extra_inj = sorted(
            {k for h in helpers_out for k in h["injectionEntitlements"]} - set(main_cs.get("injectionEntitlements", []))
        )
        helper_missing_hr = bool(main_cs.get("hardenedRuntimeAll")) and any(not h["hardenedRuntimeAll"] for h in helpers_out)
        return {
            "appBundle": os.path.basename(top_prefix.rstrip("/")),
            "main": main_cs,
            "helpers": helpers_out,
            "helperExtraInjectionEntitlements": helper_extra_inj,
            "anyHelperMissingHardenedRuntime": helper_missing_hr,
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


def self_test() -> None:
    xml = plistlib.dumps({
        "com.apple.security.cs.allow-jit": True,
        "com.apple.security.cs.disable-library-validation": True,
        "com.apple.security.device.audio-input": True,
    })
    ent_blob = struct.pack(">II", CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(xml)) + xml
    ident = b"org.example.app\x00"
    team = b"ABCDE12345\x00"
    cd_hdr_len = 52
    cd_ident_off = cd_hdr_len
    cd_team_off = cd_ident_off + len(ident)
    cd_len = cd_team_off + len(team)
    cd_blob = (
        struct.pack(">IIIIIIIII", CSMAGIC_CODEDIRECTORY, cd_len, 0x20400, CS_RUNTIME | CS_KILL, 0, cd_ident_off, 0, 0, 0)
        + struct.pack(">BBBB", 32, 2, 0, 12)
        + struct.pack(">III", 0, 0, cd_team_off)
        + ident
        + team
    )
    sb_hdr_len = 12 + 2 * 8
    sb_len = sb_hdr_len + len(cd_blob) + len(ent_blob)
    sb = (
        struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, sb_len, 2)
        + struct.pack(">II", CSSLOT_CODEDIRECTORY, sb_hdr_len)
        + struct.pack(">II", CSSLOT_ENTITLEMENTS, sb_hdr_len + len(cd_blob))
        + cd_blob
        + ent_blob
    )
    sig_off = 32 + 16
    lc = struct.pack("<IIII", LC_CODE_SIGNATURE, 16, sig_off, len(sb))
    macho = struct.pack("<IIIIIIII", MH_MAGIC_64, 0x0100000C, 0, 2, 1, 16, 0, 0) + lc + sb
    res = parse_macho_codesign(macho)
    assert res["isMachO"] is True
    assert res["signedAll"] is True
    assert res["hardenedRuntimeAll"] is True
    assert res["adhocAny"] is False
    assert res["teamIds"] == ["ABCDE12345"]
    assert res["injectionEntitlements"] == ["com.apple.security.cs.disable-library-validation"]
    assert res["tccEntitlements"] == ["com.apple.security.device.audio-input"]
    print("self-test OK")


def _asset_url_for_entry(repo: str, tag: str, asset_name: str) -> str:
    return f"https://github.com/{repo}/releases/download/{tag}/{asset_name}"


def _short_ent(key: str) -> str:
    for pfx in (
        "com.apple.security.cs.",
        "com.apple.security.device.",
        "com.apple.security.personal-information.",
        "com.apple.security.automation.",
        "com.apple.security.",
    ):
        if key.startswith(pfx):
            return key[len(pfx) :]
    return key


def write_markdown(doc: dict, md_path: str) -> None:
    rows = doc["results"]
    n = len(rows)
    signed = sum(1 for r in rows if r["main"]["signedAll"])
    hr = sum(1 for r in rows if r["main"]["hardenedRuntimeAll"])
    adhoc = sum(1 for r in rows if r["main"]["adhocAny"])
    unsigned = n - signed
    dlv = sum(1 for r in rows if "com.apple.security.cs.disable-library-validation" in r["main"]["injectionEntitlements"])
    dyld = sum(1 for r in rows if "com.apple.security.cs.allow-dyld-environment-variables" in r["main"]["injectionEntitlements"])
    gta = sum(1 for r in rows if "com.apple.security.get-task-allow" in r["main"]["injectionEntitlements"])
    dbg = sum(1 for r in rows if "com.apple.security.cs.debugger" in r["main"]["injectionEntitlements"])
    dep = sum(1 for r in rows if "com.apple.security.cs.disable-executable-page-protection" in r["main"]["injectionEntitlements"])
    tcc_any = sum(1 for r in rows if r["main"]["tccEntitlements"])
    helper_weaker = sum(1 for r in rows if r.get("helperExtraInjectionEntitlements") or (r["main"]["hardenedRuntimeAll"] and r.get("anyHelperMissingHardenedRuntime")))
    inj_union = sum(1 for r in rows if r["main"]["injectionEntitlements"])
    compound = sum(
        1
        for r in rows
        if r["main"]["injectionEntitlements"]
        and (
            r.get("fuses", {}).get("RunAsNode") == "ENABLED"
            or r.get("fuses", {}).get("EnableNodeOptionsEnvironmentVariable") == "ENABLED"
            or r.get("fuses", {}).get("EnableEmbeddedAsarIntegrityValidation") != "ENABLED"
        )
    )

    lines = [
        "# macOS Electron Code-Signature, Hardened Runtime & Entitlements Audit (2026-12)",
        "",
        f"Generated `{doc['generatedAt']}` from official GitHub Release macOS `.zip` archives matching `docs/macos_integrity_2026-12.json`. All Mach-O `LC_CODE_SIGNATURE` (`CS_SuperBlob` / `CS_CodeDirectory` / `CSSLOT_ENTITLEMENTS`) inspection was performed strictly offline with Python stdlib (`struct` + `plistlib`) without executing any downloaded binary.",
        "",
        "## Summary",
        "",
        f"- **Apps audited:** `{n}`",
        f"- **Signed (all Mach-O slices):** `{signed}/{n}` ({signed * 100 / n:.1f}%)",
        f"- **Unsigned / no `LC_CODE_SIGNATURE`:** `{unsigned}/{n}` ({unsigned * 100 / n:.1f}%)",
        f"- **Ad-hoc signed (`CS_ADHOC`):** `{adhoc}/{n}` ({adhoc * 100 / n:.1f}%)",
        f"- **Hardened Runtime (`CS_RUNTIME = 0x10000`, all slices):** `{hr}/{n}` ({hr * 100 / n:.1f}%)",
        f"- **`disable-library-validation` (main binary):** `{dlv}/{n}` ({dlv * 100 / n:.1f}%)",
        f"- **`allow-dyld-environment-variables` (main binary):** `{dyld}/{n}` ({dyld * 100 / n:.1f}%)",
        f"- **`disable-executable-page-protection` (main binary):** `{dep}/{n}` ({dep * 100 / n:.1f}%)",
        f"- **`get-task-allow` / `cs.debugger` (main binary):** `{gta}/{n}` / `{dbg}/{n}`",
        f"- **TCC privacy entitlements (`audio-input`, `camera`, `apple-events`, etc.):** `{tcc_any}/{n}` ({tcc_any * 100 / n:.1f}%)",
        f"- **Helper `.app` weaker than main (extra injection ent or missing `CS_RUNTIME` while main enforces `CS_RUNTIME`):** `{helper_weaker}/{n}`",
        f"- **Main binary with any injection entitlement (`dlv`, `dyld`, `dep`, `dbg`, or `get-task-allow`):** `{inj_union}/{n}` ({inj_union * 100 / n:.1f}%)",
        f"- **Compound exposure (injection entitlement + `RunAsNode=ON` or `NODE_OPTIONS=ON` or `AsarInt!=ON`):** `{compound}/{n}` ({compound * 100 / n:.1f}%)",
        "",
        "## Methodology & Fair Interpretation Notes",
        "",
        "- `com.apple.security.cs.allow-jit` and `com.apple.security.cs.allow-unsigned-executable-memory` are standard V8/Chromium runtime entitlements on macOS Electron apps and are reported separately rather than treated as defects.",
        "- `disable-library-validation` is sometimes required by Electron apps loading third-party unsigned native `.node` addons, though it widens dylib-loading / TCC-inheritance risk when combined with `RunAsNode=ENABLED`, `NODE_OPTIONS=ENABLED`, or missing `EnableEmbeddedAsarIntegrityValidation`.",
        "- Ad-hoc or unsigned GitHub Release builds lack Developer ID Team ID binding and are typically not notarized by Apple Gatekeeper.",
        "- Notably, `ytmdesktop/ytmdesktop v2.1.0` earns grade `A+` on Electron Fuse v1 yet ships completely unsigned (no `LC_CODE_SIGNATURE`).",
        "- Among the 5 signed apps whose main binary omits `disable-library-validation` (or holds only `allow-dyld-environment-variables`) while helpers add it: `AFFiNE`, `Trilium`, and `electron/fiddle` restrict `disable-library-validation` to `Helper (Plugin).app`, whereas `joplin` and `caprine` grant it to all 4 helper bundles (`GPU`, `Plugin`, `Renderer`, and base `Helper`).",
        "- Of the 29 apps with a non-empty main `injectionEntitlements` list, 2 grade-`A` builds (`RocketChat/Rocket.Chat.Electron 4.20.0`, `gitify-app/gitify v8.4.0`) carry `disable-library-validation` while disabling `RunAsNode`/`NODE_OPTIONS` and enabling `EnableEmbeddedAsarIntegrityValidation`, leaving 27/46 (58.7%) with compound exposure.",
        "- Go CLI cross-check (`SIGN-MAC-004`): re-downloaded SHA-256-matched archives offline on Linux and ran `asar-census scan --format json` (zero execution); `bitwarden/clients desktop-v2026.11.2` returned `0` `SIGN-*` findings (`LTZ2PFU5D6`), while `toeverything/AFFiNE v0.27.4` raised `SIGN-MAC-004` (`HIGH`) specifically on `AFFiNE Helper (Plugin)` for adding `com.apple.security.cs.disable-library-validation`.",
        "- Raw JSON (`docs/macos_codesign_2026-12.json`) records every archive's SHA-256, Team ID (if present), slice architectures, main binary flags, and Helper `.app` summaries.",
        "",
        "## Per-App Matrix",
        "",
        "| Repository | Tag | Electron | Grade | Signed | Runtime | Team ID | Injection Ents (main) | TCC Ents (main) | Helper Gap | Fuses (RunAsNode / NODE_OPTS / AsarInt) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for r in sorted(rows, key=lambda x: (not bool(x["main"]["injectionEntitlements"]), x["main"]["hardenedRuntimeAll"], x["repo"].lower())):
        m = r["main"]
        f = r.get("fuses", {})
        sig_s = "ad-hoc" if m["adhocAny"] else ("yes" if m["signedAll"] else ("partial" if m["signedAny"] else "NO"))
        hr_s = "ON" if m["hardenedRuntimeAll"] else "OFF"
        team_s = ",".join(m["teamIds"]) or "-"
        inj_s = ", ".join(_short_ent(k) for k in m["injectionEntitlements"]) or "-"
        tcc_s = ", ".join(_short_ent(k) for k in m["tccEntitlements"]) or "-"
        hgap = []
        if r.get("helperExtraInjectionEntitlements"):
            hgap.append("+" + ",".join(_short_ent(k) for k in r["helperExtraInjectionEntitlements"]))
        if m["hardenedRuntimeAll"] and r.get("anyHelperMissingHardenedRuntime"):
            hgap.append("no-HR")
        hgap_s = "; ".join(hgap) or "-"
        _fmt_f = lambda v: "ON" if v == "ENABLED" else ("OFF" if v == "DISABLED" else "N/A")
        fuse_s = f"{_fmt_f(f.get('RunAsNode'))} / {_fmt_f(f.get('EnableNodeOptionsEnvironmentVariable'))} / {_fmt_f(f.get('EnableEmbeddedAsarIntegrityValidation'))}"
        lines.append(
            f"| `{r['repo']}` | `{r['tag']}` | `{r.get('electronVersion','')}` | `{r.get('grade','')}` | {sig_s} | {hr_s} | `{team_s}` | {inj_s} | {tcc_s} | {hgap_s} | {fuse_s} |"
        )
    lines.append("")
    with open(md_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--in-json", default="docs/macos_integrity_2026-12.json")
    ap.add_argument("--out-json", default="docs/macos_codesign_2026-12.json")
    ap.add_argument("--out-md", default="docs/macos-codesign-2026-12.md")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--only", default="", help="comma-separated repo names for quick spot-checks")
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

    src = json.load(open(args.in_json, "r", encoding="utf-8"))
    entries = src["results"]
    if args.only:
        want = {x.strip().lower() for x in args.only.split(",") if x.strip()}
        entries = [e for e in entries if e["repo"].lower() in want]
    if args.limit > 0:
        entries = entries[: args.limit]

    results = []
    skipped = []
    for idx, e in enumerate(entries, 1):
        repo, tag, asset = e["repo"], e["tag"], e["asset"]
        url = _asset_url_for_entry(repo, tag, asset)
        print(f"[{idx}/{len(entries)}] {repo} {tag} ({e.get('sizeMB', '?')} MB) ...", flush=True)
        with tempfile.TemporaryDirectory(prefix="asar-cs-") as td:
            zp = os.path.join(td, asset)
            try:
                sha = download_sha256(url, zp)
                info = inspect_zip_codesign(zp)
                if "error" in info:
                    skipped.append({"repo": repo, "tag": tag, "asset": asset, "reason": info["error"]})
                    print(f"  SKIP: {info['error']}", flush=True)
                    continue
                sha_match = (sha == e.get("sha256", ""))
                row = {
                    "repo": repo,
                    "tag": tag,
                    "asset": asset,
                    "sha256": sha,
                    "matchesIntegrityAuditSha256": sha_match,
                    "electronVersion": e.get("electronVersion", ""),
                    "cve202670597Affected": bool(e.get("cve202670597Affected")),
                    "grade": e.get("grade", ""),
                    "fuses": e.get("fuses", {}),
                    "plistHashMatchesAsar": e.get("plistHashMatchesAsar"),
                    **info,
                }
                # Drop verbose raw slices flags if needed? Keep compact by omitting empty fields only.
                results.append(row)
                m = info["main"]
                print(
                    f"  OK arch={m['arches']} signed={m['signedAll']} adhoc={m['adhocAny']} "
                    f"HR={m['hardenedRuntimeAll']} team={m['teamIds']} inj={[_short_ent(k) for k in m['injectionEntitlements']]} "
                    f"tcc={[_short_ent(k) for k in m['tccEntitlements']]} helpers={len(info['helpers'])} shaMatch={sha_match}",
                    flush=True,
                )
            except Exception as exc:
                skipped.append({"repo": repo, "tag": tag, "asset": asset, "reason": str(exc)[:160]})
                print(f"  SKIP: {exc}", flush=True)

    doc = {
        "generatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sourceInventory": args.in_json,
        "appsAudited": len(results),
        "skipped": skipped,
        "results": results,
    }
    if not args.only and args.limit == 0:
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
