package audit

import (
	"strings"
	"testing"
)

func TestWave54_StrictPlistAndSafeSecretPrefix(t *testing.T) {
	// XML comment and Resources/app.asar.bak must NOT satisfy ElectronAsarIntegrity.
	commented := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <!-- <key>ElectronAsarIntegrity</key> -->
  <key>CFBundleName</key><string>Demo</string>
</dict></plist>`)
	if _, ok := parseElectronAsarIntegrityPlist(commented); ok {
		t.Fatal("commented ElectronAsarIntegrity must not be treated as present")
	}

	bakOnly := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ElectronAsarIntegrity</key>
  <dict>
    <key>Resources/app.asar.bak</key>
    <dict><key>algorithm</key><string>SHA256</string><key>hash</key><string>` + strings.Repeat("a", 64) + `</string></dict>
  </dict>
</dict></plist>`)
	entries, ok := parseElectronAsarIntegrityPlist(bakOnly)
	if !ok {
		t.Fatal("expected ElectronAsarIntegrity dict detected")
	}
	if _, hasApp := entries["Resources/app.asar"]; hasApp {
		t.Fatal("Resources/app.asar.bak must not populate Resources/app.asar")
	}

	valid := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ElectronAsarIntegrity</key>
  <dict>
    <key>Resources/app.asar</key>
    <dict><key>algorithm</key><string>SHA256</string><key>hash</key><string>` + strings.Repeat("b", 64) + `</string></dict>
  </dict>
</dict></plist>`)
	entries2, ok2 := parseElectronAsarIntegrityPlist(valid)
	if !ok2 || entries2["Resources/app.asar"] != strings.Repeat("b", 64) {
		t.Fatalf("expected valid Resources/app.asar hash parsed, ok=%v entries=%v", ok2, entries2)
	}

	// safeSecretPrefix must stop at static prefix without leaking secret payload chars.
	ghp := "gh" + "p_" + "SECRET_TAIL_123456"
	if got := safeSecretPrefix(ghp); got != "ghp_" {
		t.Fatalf("expected static prefix ghp_, got %q", got)
	}
	sk := "sk" + "-" + "SECRET_TAIL_123456"
	if got := safeSecretPrefix(sk); got != "sk-" {
		t.Fatalf("expected static prefix sk-, got %q", got)
	}
}
