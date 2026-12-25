package audit

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildSyntheticMachO(flags uint32, xmlPlist string) []byte {
	const (
		mhMagic64          uint32 = 0xFEEDFACF
		mhExecute          uint32 = 2
		lcCodeSig          uint32 = 0x1D
		csMagicEmbeddedSig uint32 = 0xFADE0CC0
		csMagicCodeDir     uint32 = 0xFADE0C02
		csMagicEntitle     uint32 = 0xFADE7171
		csSlotCodeDir      uint32 = 0x0
		csSlotEntitle      uint32 = 0x5
	)
	entBlob := make([]byte, 8+len(xmlPlist))
	binary.BigEndian.PutUint32(entBlob[0:4], csMagicEntitle)
	binary.BigEndian.PutUint32(entBlob[4:8], uint32(len(entBlob)))
	copy(entBlob[8:], xmlPlist)

	ident := append([]byte("org.example.demo"), 0)
	team := append([]byte("ABCDE12345"), 0)
	identOff := 52
	teamOff := identOff + len(ident)
	cd := make([]byte, teamOff+len(team))
	binary.BigEndian.PutUint32(cd[0:4], csMagicCodeDir)
	binary.BigEndian.PutUint32(cd[4:8], uint32(len(cd)))
	binary.BigEndian.PutUint32(cd[8:12], 0x20400)
	binary.BigEndian.PutUint32(cd[12:16], flags)
	binary.BigEndian.PutUint32(cd[20:24], uint32(identOff))
	cd[37] = 2
	binary.BigEndian.PutUint32(cd[48:52], uint32(teamOff))
	copy(cd[identOff:], ident)
	copy(cd[teamOff:], team)

	sbHdr := 12 + 2*8
	sb := make([]byte, sbHdr+len(cd)+len(entBlob))
	binary.BigEndian.PutUint32(sb[0:4], csMagicEmbeddedSig)
	binary.BigEndian.PutUint32(sb[4:8], uint32(len(sb)))
	binary.BigEndian.PutUint32(sb[8:12], 2)
	binary.BigEndian.PutUint32(sb[12:16], csSlotCodeDir)
	binary.BigEndian.PutUint32(sb[16:20], uint32(sbHdr))
	binary.BigEndian.PutUint32(sb[20:24], csSlotEntitle)
	binary.BigEndian.PutUint32(sb[24:28], uint32(sbHdr+len(cd)))
	copy(sb[sbHdr:], cd)
	copy(sb[sbHdr+len(cd):], entBlob)

	hdr := make([]byte, 32+16)
	binary.LittleEndian.PutUint32(hdr[0:4], mhMagic64)
	binary.LittleEndian.PutUint32(hdr[4:8], 0x0100000C)
	binary.LittleEndian.PutUint32(hdr[12:16], mhExecute)
	binary.LittleEndian.PutUint32(hdr[16:20], 1)
	binary.LittleEndian.PutUint32(hdr[20:24], 16)
	binary.LittleEndian.PutUint32(hdr[32:36], lcCodeSig)
	binary.LittleEndian.PutUint32(hdr[36:40], 16)
	binary.LittleEndian.PutUint32(hdr[40:44], uint32(len(hdr)))
	binary.LittleEndian.PutUint32(hdr[44:48], uint32(len(sb)))
	return append(hdr, sb...)
}

func TestScanTargetFlagsWeakerHelperBundle(t *testing.T) {
	const csRuntime uint32 = 0x00010000
	root := t.TempDir()
	mainPath := filepath.Join(root, "Demo.app", "Contents", "MacOS", "Demo")
	gpuPath := filepath.Join(root, "Demo.app", "Contents", "Frameworks", "Demo Helper (GPU).app", "Contents", "MacOS", "Demo Helper (GPU)")
	pluginPath := filepath.Join(root, "Demo.app", "Contents", "Frameworks", "Demo Helper (Plugin).app", "Contents", "MacOS", "Demo Helper (Plugin)")
	for _, p := range []string{mainPath, gpuPath, pluginPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cleanPlist := `<plist><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>`
	dlvPlist := `<plist><dict><key>com.apple.security.cs.disable-library-validation</key><true/></dict></plist>`

	if err := os.WriteFile(mainPath, buildSyntheticMachO(csRuntime, cleanPlist), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gpuPath, buildSyntheticMachO(csRuntime, cleanPlist), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pluginPath, buildSyntheticMachO(csRuntime, dlvPlist), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanTarget(root)
	if err != nil {
		t.Fatalf("ScanTarget: %v", err)
	}
	if rep.Signing == nil || !rep.Signing.HardenedRuntime || len(rep.Signing.InjectionEntitlements) != 0 {
		t.Fatalf("expected clean main signing metadata, got %+v", rep.Signing)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected exactly 1 SIGN-MAC-004 finding, got %+v", rep.Findings)
	}
	f := rep.Findings[0]
	if f.RuleID != "SIGN-MAC-004" || f.Severity != "HIGH" || !strings.Contains(f.Detail, "disable-library-validation") {
		t.Fatalf("unexpected helper finding: %+v", f)
	}
	// Regression: helper omitting Hardened Runtime must also fire SIGN-MAC-004.
	noHRPath := filepath.Join(root, "Demo.app", "Contents", "Frameworks", "Demo Helper (Renderer).app", "Contents", "MacOS", "Demo Helper (Renderer)")
	if err := os.MkdirAll(filepath.Dir(noHRPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(noHRPath, buildSyntheticMachO(0, cleanPlist), 0o644); err != nil {
		t.Fatal(err)
	}
	rep2, err := ScanTarget(root)
	if err != nil {
		t.Fatalf("ScanTarget 2: %v", err)
	}
	if len(rep2.Findings) != 2 {
		t.Fatalf("expected 2 SIGN-MAC-004 findings (dlv + missing HR), got %+v", rep2.Findings)
	}
}
