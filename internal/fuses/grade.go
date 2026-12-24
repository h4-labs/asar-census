package fuses

import (
	"fmt"
	"html"
	"strconv"
	"strings"
)

// Grade computes a deterministic hardening grade (A+, A, B, C, D, F) from
// decoded Electron Fuse V1 flags and Electron version.
func Grade(fr *FuseReport) (grade, color, reason string) {
	if fr == nil || !fr.Found {
		return "?", "#6e7681", "no fuse wire found"
	}
	b := fr.ByName
	execOff := b["RunAsNode"] == StateDisable &&
		b["EnableNodeOptionsEnvironmentVariable"] == StateDisable &&
		b["EnableNodeCliInspectArguments"] == StateDisable
	asarInt := b["EnableEmbeddedAsarIntegrityValidation"] == StateEnable
	onlyAsar := b["OnlyLoadAppFromAsar"] == StateEnable
	cookie := b["EnableCookieEncryption"] == StateEnable

	if isPreCVE202670597(fr.ElectronVersion) {
		return "F", "#f85149", "EOL Electron " + fr.ElectronVersion + " (predates 39.8.8/40.9.0/41.2.1; CVE-2026-70597 affects macOS)"
	}
	if execOff && asarInt && onlyAsar && cookie {
		return "A+", "#2ea043", "exec/debug disabled, ASAR integrity + cookie encryption enabled"
	}
	if execOff && asarInt && onlyAsar {
		return "A", "#3fb950", "exec/debug disabled, ASAR integrity enabled"
	}
	if execOff && onlyAsar {
		return "B", "#58a6ff", "exec/debug disabled, OnlyLoadAppFromAsar enabled"
	}
	if execOff {
		return "C", "#d29922", "exec/debug disabled, ASAR integrity not enabled"
	}
	disabledCount := 0
	for _, k := range []string{"RunAsNode", "EnableNodeOptionsEnvironmentVariable", "EnableNodeCliInspectArguments"} {
		if b[k] == StateDisable {
			disabledCount++
		}
	}
	if disabledCount > 0 {
		return "D", "#db6d28", fmt.Sprintf("partial exec/debug hardening (%d/3 disabled)", disabledCount)
	}
	return "F", "#f85149", "RunAsNode, NODE_OPTIONS, and --inspect all enabled"
}

func isPreCVE202670597(ver string) bool {
	parts := strings.Split(strings.TrimSpace(ver), ".")
	if len(parts) < 3 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj <= 0 {
		return false
	}
	switch {
	case maj < 39:
		return true
	case maj == 39:
		return min < 8 || (min == 8 && pat < 8)
	case maj == 40:
		return min < 9
	case maj == 41:
		return min < 2 || (min == 2 && pat < 1)
	default:
		return false
	}
}

// RenderBadgeSVG returns a self-contained flat SVG shield summarizing the fuse grade.
func RenderBadgeSVG(label, grade, color, title string) string {
	if label == "" {
		label = "electron fuses"
	}
	lw := len(label)*6 + 18
	rw := len(grade)*8 + 18
	total := lw + rw
	lx := float64(lw) / 2
	rx := float64(lw) + float64(rw)/2
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">
  <title>%s</title>
  <rect width="%d" height="20" rx="3" fill="#24292f"/>
  <rect x="%d" width="%d" height="20" rx="3" fill="%s"/>
  <rect x="%d" width="4" height="20" fill="%s"/>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="%.1f" y="14">%s</text>
    <text x="%.1f" y="14" font-weight="700">%s</text>
  </g>
</svg>
`,
		total,
		html.EscapeString(label), html.EscapeString(grade),
		html.EscapeString(title),
		total,
		lw, rw, html.EscapeString(color),
		lw, html.EscapeString(color),
		lx, html.EscapeString(label),
		rx, html.EscapeString(grade),
	)
}
