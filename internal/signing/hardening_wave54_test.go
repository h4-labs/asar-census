package signing

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestWave54_InspectFileRejectsZeroedPECertDirAndArrayTruePlist(t *testing.T) {
	// Minimal PE32+ pointing IMAGE_DIRECTORY_ENTRY_SECURITY to 16 zeroed bytes (not WIN_CERT_TYPE_PKCS_SIGNED_DATA).
	pe := make([]byte, 0x220)
	copy(pe[0:2], "MZ")
	binary.LittleEndian.PutUint32(pe[0x3C:0x40], 0x80)
	copy(pe[0x80:0x84], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[0x80+20:0x80+22], 0xF0)
	opt := 0x80 + 24
	binary.LittleEndian.PutUint16(pe[opt:opt+2], peMagic64)
	binary.LittleEndian.PutUint32(pe[opt+108:opt+112], 16)
	dd := opt + 112
	binary.LittleEndian.PutUint32(pe[dd+32:dd+36], 0x200)
	binary.LittleEndian.PutUint32(pe[dd+36:dd+40], 0x20)

	p := filepath.Join(t.TempDir(), "fake.exe")
	if err := os.WriteFile(p, pe, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != "pe" || rep.Signed {
		t.Fatalf("expected unsigned PE for zeroed cert dir, got %+v", rep)
	}

	// <array><true/></array> must NOT be treated as a top-level boolean entitlement=true.
	plist := []byte(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.get-task-allow</key><array><true/></array>
  <key>com.apple.security.cs.disable-library-validation</key><true/>
</dict></plist>`)
	keys := parseXMLPlistTrueKeys(plist)
	if keys["com.apple.security.get-task-allow"] {
		t.Fatal("array-nested <true/> must not set entitlement key true")
	}
	if !keys["com.apple.security.cs.disable-library-validation"] {
		t.Fatal("expected top-level <true/> entitlement key to be set")
	}
}
