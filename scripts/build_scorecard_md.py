#!/usr/bin/env python3
"""Generate docs/electron-scorecard-2026-12.md deterministically from the scorecard JSON."""

from __future__ import annotations

import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_scorecard_site import (  # noqa: E402
    FUSE_KEYS,
    fuse_grade,
    is_fully_hardened,
    precedes_cve_2026_70597,
)

GRADE_ORDER = {"A+": 0, "A": 1, "B": 2, "C": 3, "D": 4, "F": 5, "?": 6}


def fmt_cell(val: str) -> str:
    return val if val in ("ENABLED", "DISABLED") else "N/A"


def fuse_counts(pool: list[dict], key: str) -> tuple[int, int, int]:
    app = [r for r in pool if (r.get("fuses") or {}).get(key) in ("ENABLED", "DISABLED")]
    on = sum(1 for r in app if (r.get("fuses") or {}).get(key) == "ENABLED")
    return on, len(app), len(pool) - len(app)


def pct(num: int, den: int) -> str:
    return f"{(100.0 * num / den):.1f}%" if den else "0.0%"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-in", default="docs/electron_scorecard_2026-12-23.json")
    ap.add_argument("--md-out", default="docs/electron-scorecard-2026-12.md")
    args = ap.parse_args()

    doc = json.load(open(args.json_in, "r", encoding="utf-8"))
    rows = list(doc.get("results") or [])
    n = len(rows)
    gen_date = (doc.get("generatedAt") or "")[:10]
    plats = collections.Counter(r.get("platform") or "?" for r in rows)
    grades = collections.Counter(
        fuse_grade(r.get("fuses") or {}, r.get("electronVersion") or "", r.get("platform") or "")
        for r in rows
    )

    hard = sorted(
        (r["repo"] for r in rows if is_fully_hardened(r.get("fuses") or {})),
        key=str.lower,
    )
    hard_cookie = sorted(
        (
            r["repo"]
            for r in rows
            if is_fully_hardened(r.get("fuses") or {})
            and (r.get("fuses") or {}).get("EnableCookieEncryption") == "ENABLED"
        ),
        key=str.lower,
    )
    mac_pre = sorted(
        (r for r in rows if r.get("platform") == "macos" and precedes_cve_2026_70597(r.get("electronVersion") or "")),
        key=lambda x: x["repo"].lower(),
    )
    nonmac_pre = [
        r for r in rows if r.get("platform") != "macos" and precedes_cve_2026_70597(r.get("electronVersion") or "")
    ]

    pool_2026 = [r for r in rows if (r.get("publishedAt") or "").startswith("2026")]
    pool_patched = [r for r in rows if not precedes_cve_2026_70597(r.get("electronVersion") or "")]

    def cohort_row(label: str, pool: list[dict]) -> str:
        ra_on, ra_app, _ = fuse_counts(pool, "RunAsNode")
        no_on, no_app, _ = fuse_counts(pool, "EnableNodeOptionsEnvironmentVariable")
        in_on, in_app, _ = fuse_counts(pool, "EnableNodeCliInspectArguments")
        ai_on, ai_app, _ = fuse_counts(pool, "EnableEmbeddedAsarIntegrityValidation")
        hd = sum(1 for r in pool if is_fully_hardened(r.get("fuses") or {}))
        return (
            f"| {label} | {len(pool)} | {ra_on}/{ra_app} ({pct(ra_on, ra_app)}) "
            f"| {no_on}/{no_app} ({pct(no_on, no_app)}) "
            f"| {in_on}/{in_app} ({pct(in_on, in_app)}) "
            f"| {ai_on}/{ai_app} ({pct(ai_on, ai_app)}) "
            f"| **{hd}/{len(pool)} ({pct(hd, len(pool))})** |"
        )

    lines: list[str] = [
        f"# 2026 Open-Source Electron Fuse & ASAR Hardening Scorecard ({n} Apps)",
        "",
        f"Reproducible offline audit of official public GitHub Release archives (`.tar.gz`, `.zip`, `.deb`, and Type-2 `.AppImage` extracted via ELF64/SquashFS v4.0 `unsquashfs`) for **{n} open-source Electron desktop apps** (`{plats['linux']}` Linux, `{plats['macos']}` macOS, `{plats['windows']}` Windows), updated **`{gen_date}`** using `asar-census` (`CGO_ENABLED=0`, zero network during scanning, **zero downloaded binaries executed**). Each archive's full SHA-256 digest is recorded in [`electron_scorecard_2026-12-23.json`](electron_scorecard_2026-12-23.json) and [`electron_scorecard_2026-12-23.csv`](electron_scorecard_2026-12-23.csv), and browsable in the [interactive explorer](https://h4-labs.github.io/asar-census/).",
        "",
        "## Reproduce",
        "",
        "```bash",
        "go build -o /tmp/asar-census ./cmd/asar-census",
        "python3 scripts/run_scorecard.py --bin /tmp/asar-census --max-apps 30 --out docs/electron_scorecard_2026-12-23.json",
        f"python3 scripts/expand_scorecard.py --bin /tmp/asar-census --scorecard docs/electron_scorecard_2026-12-23.json --target-total {n}",
        "python3 scripts/build_scorecard_site.py",
        "python3 scripts/build_scorecard_md.py",
        "```",
        "",
        f"## Aggregate Findings (`{n} / {n}` Fuse Wires Decoded — Applicable Non-`N/A` Denominators)",
        "",
        "| Fuse / Check | Enabled / Applicable | Share of Applicable | `N/A` (Older ABI) |",
        "|---|---:|---:|---:|",
    ]
    for k in FUSE_KEYS:
        on, app, na = fuse_counts(rows, k)
        lines.append(f"| `{k}` **ENABLED** | {on} / {app} | {pct(on, app)} | {na} |")
    lines.extend([
        f"| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (**macOS builds** — `CVE-2026-70597`) | {len(mac_pre)} / {plats['macos']} macOS | {pct(len(mac_pre), plats['macos'])} | — |",
        f"| Electron `< 39.8.8 / 40.9.0 / 41.2.1` (non-macOS EOL branches) | {len(nonmac_pre)} / {n - plats['macos']} non-macOS | {pct(len(nonmac_pre), n - plats['macos'])} | — |",
        f"| **Fully hardened** (exec/debug disabled + both ASAR integrity fuses enabled) | **{len(hard)} / {n}** | **{pct(len(hard), n)}** | — |",
        f"| **Fully hardened + cookie encryption** | **{len(hard_cookie)} / {n}** | **{pct(len(hard_cookie), n)}** | — |",
        "",
        f"**Deterministic Fuse Grade distribution (macOS-only `CVE-2026-70597` cap):** `A+`: {grades['A+']} · `A`: {grades['A']} · `B`: {grades['B']} · `C`: {grades['C']} · `D`: {grades['D']} · `F`: {grades['F']}",
        "",
        "### Cohort Sensitivity Check (Active / Patched Builds Only)",
        "",
        "| Cohort | `n` | `RunAsNode` ON | `NODE_OPTIONS` ON | `--inspect` ON | `AsarIntegrity` ON | Fully Hardened |",
        "|---|---:|---:|---:|---:|---:|---:|",
        cohort_row("All audited releases", rows),
        cohort_row("2026 releases only", pool_2026),
        cohort_row("Patched Electron only (`>= 39.8.8 / 40.9.0 / 41.2.1`)", pool_patched),
        "",
        "*(Older Electron 12–27 builds predate later Fuse v1 slots and therefore show `N/A`; percentages above divide strictly by apps exposing that slot. Platform note: archive discovery prefers Linux `.tar.gz`/`.deb`, so macOS/Windows builds are underrepresented, and Electron enforces `EnableEmbeddedAsarIntegrityValidation` primarily on macOS/Windows.)*",
        "",
        "## Per-App Fuse Matrix",
        "",
        "| Repository | Grade | Release | Platform | Electron | `RunAsNode` | `NODE_OPTIONS` | `--inspect` | `AsarIntegrity` | `OnlyLoadFromAsar` | `CookieEnc` |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ])

    sorted_rows = sorted(
        rows,
        key=lambda r: (
            GRADE_ORDER.get(fuse_grade(r.get("fuses") or {}, r.get("electronVersion") or "", r.get("platform") or ""), 9),
            r["repo"].lower(),
        ),
    )
    for r in sorted_rows:
        fuses = r.get("fuses") or {}
        ver = r.get("electronVersion") or ""
        plat = r.get("platform") or ""
        grade = fuse_grade(fuses, ver, plat)
        pre = precedes_cve_2026_70597(ver)
        ver_cell = f"**`{ver}`**\\*" if pre else f"`{ver}`"
        rn = fmt_cell(fuses.get("RunAsNode", ""))
        if r["repo"].lower() == "vscodium/vscodium" and rn == "ENABLED":
            rn = "ENABLED\\*\\*"
        lines.append(
            f"| [`{r['repo']}`](https://github.com/{r['repo']}) | **`{grade}`** | `{r['tag']}` | {plat} | {ver_cell} "
            f"| {rn} | {fmt_cell(fuses.get('EnableNodeOptionsEnvironmentVariable', ''))} "
            f"| {fmt_cell(fuses.get('EnableNodeCliInspectArguments', ''))} "
            f"| {fmt_cell(fuses.get('EnableEmbeddedAsarIntegrityValidation', ''))} "
            f"| {fmt_cell(fuses.get('OnlyLoadAppFromAsar', ''))} "
            f"| {fmt_cell(fuses.get('EnableCookieEncryption', ''))} |"
        )

    mac_pre_str = ", ".join(f"`{r['repo']}` (`{r['electronVersion']}`)" for r in mac_pre)
    lines.extend([
        "",
        "\\* Electron version precedes `CVE-2026-70597` fixes (`39.8.8`, `40.9.0`, `41.2.1` — macOS TOCTOU race in parent signature verification for `ELECTRON_RUN_AS_NODE` / `NODE_OPTIONS` fuses). Non-macOS builds below `39.8.8` are flagged as EOL Electron branches, not for the macOS-specific advisory itself.  ",
        "\\*\\* `VSCodium` intentionally keeps `RunAsNode` enabled for its Node.js extension host architecture.",
        "",
        "## Notable Highlights & Caveats",
        "",
        f"- **Only {len(hard)} of {n} apps ({pct(len(hard), n)})** disabled all three Node execution/debug fuses *and* enabled both ASAR integrity fuses: {', '.join(f'`{x}`' for x in hard)}.",
        f"- **Only {len(hard_cookie)} of {n} ({pct(len(hard_cookie), n)})** also enabled `EnableCookieEncryption`: {', '.join(f'`{x}`' for x in hard_cookie)}.",
        f"- **{len(mac_pre)} macOS release builds** ship Electron versions prior to the `CVE-2026-70597` patches: {mac_pre_str}.",
        "- **`ASAR-*` static regex counts stay in raw JSON only** (not ranked here) because minified bundles require manual review.",
        "- **Canonical project note:** `Fabio286/antares` redirects to `antares-sql/antares` (`133` audited builds / `132` canonical projects); `siddharthvaddem/openscreen` is archived (`v1.5.0`) with active continuation at `getopenscreen/openscreen` (`v2.5.0`).",
        "- **Build-time fuses are public release metadata**, not private exploits. No unsolicited public issues were auto-filed.",
        "",
    ])
    with open(args.md_out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(f"wrote {args.md_out} ({n} apps)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
