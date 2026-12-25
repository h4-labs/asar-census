package fuses

import (
	"strings"
	"testing"
)

func TestGradeAndBadgeSVG(t *testing.T) {
	full := &FuseReport{
		Found:           true,
		ElectronVersion: "45.4.1",
		ByName: map[string]FuseState{
			"RunAsNode":                             StateDisable,
			"EnableNodeOptionsEnvironmentVariable":  StateDisable,
			"EnableNodeCliInspectArguments":         StateDisable,
			"EnableEmbeddedAsarIntegrityValidation": StateEnable,
			"OnlyLoadAppFromAsar":                   StateEnable,
			"EnableCookieEncryption":                StateEnable,
		},
	}
	g, col, _ := Grade(full)
	if g != "A+" {
		t.Fatalf("expected A+, got %s", g)
	}
	svg := RenderBadgeSVG("electron fuses", g, col, "bitwarden")
	if !strings.Contains(svg, "<svg") || !strings.Contains(svg, "A+") {
		t.Fatalf("unexpected badge SVG: %s", svg)
	}

	// Missing cookie encryption -> A
	full.ByName["EnableCookieEncryption"] = StateDisable
	if g, _, _ := Grade(full); g != "A" {
		t.Fatalf("expected A, got %s", g)
	}

	// Pre-CVE macOS Electron (from UA string) forces F even with hardened fuses; Linux matches Python scorecard (A).
	full.ElectronVersion = "40.8.5"
	full.VersionFromUA = true
	full.BinaryPath = "/Applications/Demo.app/Contents/Frameworks/Electron Framework.framework/Electron Framework"
	if g, _, _ := Grade(full); g != "F" {
		t.Fatalf("expected F for macOS pre-CVE-2026-70597, got %s", g)
	}
	full.BinaryPath = "/opt/demo/demo"
	if g, _, _ := Grade(full); g != "A" {
		t.Fatalf("expected A for Linux build with matching fuses, got %s", g)
	}

	// Partial hardening -> D
	partial := &FuseReport{
		Found:           true,
		ElectronVersion: "44.11.2",
		ByName: map[string]FuseState{
			"RunAsNode":                            StateDisable,
			"EnableNodeOptionsEnvironmentVariable": StateEnable,
			"EnableNodeCliInspectArguments":        StateEnable,
		},
	}
	if g, _, _ := Grade(partial); g != "D" {
		t.Fatalf("expected D for partial hardening, got %s", g)
	}
}
