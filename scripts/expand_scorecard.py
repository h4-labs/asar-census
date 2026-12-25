#!/usr/bin/env python3
"""Expand the Electron Fuse Scorecard with additional OSS desktop apps.

Zero downloaded binaries are executed. Archives are SHA-256 hashed, extracted
offline (AppImages via unsquashfs), scanned with asar-census, and deleted
immediately after scanning.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_scorecard import (  # noqa: E402
    discover_asset,
    download_with_sha256,
    find_root_dir,
    run_scan,
    safe_extract,
    summarize_result,
)

EXTRA_ELECTRON_CANDIDATES = [
    "FreeTubeApp/FreeTube",
    "beekeeper-studio/beekeeper-studio",
    "element-hq/element-desktop",
    "responsively-org/responsively-app",
    "janhq/jan",
    "Mintplex-Labs/anything-llm",
    "desktop/desktop",
    "Kong/insomnia",
    "anyproto/anytype-ts",
    "streetwriters/notesnook",
    "Zettlr/Zettlr",
    "johannesjo/super-productivity",
    "siyuan-note/siyuan",
    "containers/podman-desktop",
    "rancher-sandbox/rancher-desktop",
    "Vendicated/Vesktop",
    "mongodb-js/compass",
    "session-foundation/session-desktop",
    "wireapp/wire-desktop",
    "dbgate/dbgate",
    "electerm/electerm",
    "httptoolkit/httptoolkit-desktop",
    "qishibo/AnotherRedisDesktopManager",
    "Fabio286/antares",
    "trezor/trezor-suite",
    "LedgerHQ/ledger-live",
    "triliumnext/Trilium",
    "Automattic/simplenote-electron",
    "pear-devs/pear-desktop",
    "Foundry376/Mailspring",
    "lutzroeder/netron",
    "minbrowser/min",
    "nuclearplayer/nuclear",
    "httpie/desktop",
    "mullvad/mullvadvpn-app",
    "kubernetes-sigs/headlamp",
    "arduino/arduino-ide",
    "jeffvli/feishin",
    "chaiNNer-org/chaiNNer",
    "SpacingBat3/WebCord",
    "Legcord/Legcord",
    "Bin-Huang/chatbox",
    "SchildiChat/schildichat-desktop",
    "siddharthvaddem/openscreen",
    "webadderallorg/Recordly",
    "mihomo-party-org/clash-party",
    "oldj/SwitchHosts",
    "pavlobu/deskreen",
    "MODSetter/SurfSense",
    "ai-shifu/ChatALL",
    "elie222/rakazo",
    "makecindy/cindy",
    "nexmoe/VidBee",
    "holaboss-ai/holaOS",
    "aandrew-me/ytDownloader",
    "mdiri-ai/SoduWork",
    "evolus/pencil",
    "OutlineFoundation/outline-apps",
    "Hiram-Wong/zyfun",
    "OpenCoworkAI/open-codesign",
    "4gray/iptvnator",
    "n8n-io/nod",
    "ganeshrvel/openmtp",
    "InukaAsith/TwinDesk",
    "truelockmc/streambert",
    "xushengfeng/eSearch",
    "LaoFeng-mouse/flyingmouse-format",
    "xanderfrangos/twinkle-tray",
    "yan5xu/ququ",
    "milind-soni/OpenMausBot",
    "docmirror/dev-sidecar",
    "getopenscreen/openscreen",
    "cerebroapp/cerebro",
    "ArcReel/ArcReel",
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--scorecard", required=True)
    ap.add_argument("--target-total", type=int, default=50)
    args = ap.parse_args()

    doc = json.load(open(args.scorecard, "r", encoding="utf-8"))
    existing = {r["repo"].lower() for r in doc.get("results", [])}
    seen_sha = {r["sha256"] for r in doc.get("results", []) if r.get("sha256")}
    results = list(doc.get("results", []))
    skipped = list(doc.get("skipped", []))

    for repo in EXTRA_ELECTRON_CANDIDATES:
        if len(results) >= args.target_total:
            break
        if repo.lower() in existing:
            continue
        meta = discover_asset(repo)
        if not meta:
            continue
        print(f"[{len(results)+1}/{args.target_total}] {repo} {meta['tag']} ({meta['platform']}, {round(meta['sizeBytes']/1e6,1)} MB)...", flush=True)
        with tempfile.TemporaryDirectory(prefix="asar_exp_") as tmp:
            arc = os.path.join(tmp, meta["asset"])
            ext = os.path.join(tmp, "extracted")
            os.makedirs(ext, exist_ok=True)
            try:
                sha = download_with_sha256(meta["url"], arc)
                if sha in seen_sha:
                    skipped.append({"repo": repo, "reason": f"duplicate sha256 ({sha[:12]})"})
                    print(f"  SKIP {repo}: duplicate sha256 ({sha[:12]})", flush=True)
                    continue
                safe_extract(arc, ext)
                os.remove(arc)
                root_dir = find_root_dir(ext)
                scan = run_scan(args.bin, root_dir)
                if not scan or not (scan.get("fuses") or {}).get("found"):
                    skipped.append({"repo": repo, "reason": "no Electron fuse wire decoded"})
                    print(f"  SKIP {repo}: no fuse wire", flush=True)
                    continue
                row = summarize_result(meta, sha, scan)
                results.append(row)
                existing.add(repo.lower())
                seen_sha.add(sha)
                print(
                    f"  OK plat={row['platform']} electron={row['electronVersion'] or '?'} "
                    f"RunAsNode={row['fuses']['RunAsNode']} NODE_OPT={row['fuses']['EnableNodeOptionsEnvironmentVariable']} "
                    f"Inspect={row['fuses']['EnableNodeCliInspectArguments']} "
                    f"AsarInt={row['fuses']['EnableEmbeddedAsarIntegrityValidation']} "
                    f"OnlyAsar={row['fuses']['OnlyLoadAppFromAsar']} "
                    f"Cookie={row['fuses']['EnableCookieEncryption']}",
                    flush=True,
                )
            except Exception as exc:
                skipped.append({"repo": repo, "reason": str(exc)[:180]})
                print(f"  SKIP {repo}: {exc}", flush=True)

    doc["generatedAt"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc["appsAudited"] = len(results)
    doc["results"] = results
    doc["skipped"] = skipped
    with open(args.scorecard, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    print(f"\nDONE: total audited={len(results)} -> {args.scorecard}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
