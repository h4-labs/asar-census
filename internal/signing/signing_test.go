package signing

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func buildTestMachO(flags uint32, xmlPlist string, team string, ftype uint32) []byte {
	entPayload := []byte(xmlPlist)
	entBlob := make([]byte, 8+len(entPayload))
	binary.BigEndian.PutUint32(entBlob[0:4], csMagicEntitle)
	binary.BigEndian.PutUint32(entBlob[4:8], uint32(len(entBlob)))
	copy(entBlob[8:], entPayload)

	ident := append([]byte("org.example.app"), 0)
	teamB := append([]byte(team), 0)
	identOff := 52
	teamOff := identOff + len(ident)
	cdLen := teamOff + len(teamB)
	cd := make([]byte, cdLen)
	binary.BigEndian.PutUint32(cd[0:4], csMagicCodeDir)
	binary.BigEndian.PutUint32(cd[4:8], uint32(cdLen))
	binary.BigEndian.PutUint32(cd[8:12], 0x20400)
	binary.BigEndian.PutUint32(cd[12:16], flags)
	binary.BigEndian.PutUint32(cd[20:24], uint32(identOff))
	cd[37] = 2 // SHA-256
	binary.BigEndian.PutUint32(cd[48:52], uint32(teamOff))
	copy(cd[identOff:], ident)
	copy(cd[teamOff:], teamB)

	sbHdr := 12 + 2*8
	sbLen := sbHdr + len(cd) + len(entBlob)
	sb := make([]byte, sbLen)
	binary.BigEndian.PutUint32(sb[0:4], csMagicEmbeddedSig)
	binary.BigEndian.PutUint32(sb[4:8], uint32(sbLen))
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
	binary.LittleEndian.PutUint32(hdr[12:16], ftype)
	binary.LittleEndian.PutUint32(hdr[16:20], 1)
	binary.LittleEndian.PutUint32(hdr[20:24], 16)
	binary.LittleEndian.PutUint32(hdr[32:36], lcCodeSig)
	binary.LittleEndian.PutUint32(hdr[36:40], 16)
	binary.LittleEndian.PutUint32(hdr[40:44], uint32(len(hdr)))
	binary.LittleEndian.PutUint32(hdr[44:48], uint32(len(sb)))
	return append(hdr, sb...)
}

func TestInspectMachOAndPE(t *testing.T) {
	// Signed Mach-O executable with Hardened Runtime + debugger + false dlv (must NOT flag false dlv).
	xml := `<?xml version="1.0"?><plist><dict>
		<key>com.apple.security.cs.allow-jit</key><true/>
		<key>com.apple.security.cs.disable-library-validation</key><false/>
		<key>com.apple.security.cs.debugger</key><true/>
	</dict></plist>`
	m := buildTestMachO(csRuntime, xml, "ABCDE12345", mhExecute)
	rep := InspectBytes(m)
	if rep.Format != "macho" || !rep.Signed || !rep.HardenedRuntime || rep.Adhoc || rep.TeamID != "ABCDE12345" {
		t.Fatalf("unexpected Mach-O report: %+v", rep)
	}
	if len(rep.InjectionEntitlements) != 1 || rep.InjectionEntitlements[0] != "com.apple.security.cs.debugger" {
		t.Fatalf("expected only cs.debugger true, got %+v", rep.InjectionEntitlements)
	}

	// Dylib (ftype=6) must be ignored.
	dylib := buildTestMachO(csRuntime, xml, "ABCDE12345", 6)
	if r := InspectBytes(dylib); r.Format != "unknown" {
		t.Fatalf("expected dylib ignored, got %+v", r)
	}

	// Ad-hoc unsigned HR check.
	adhoc := buildTestMachO(csAdhoc, "<plist><dict/></plist>", "", mhExecute)
	ar := InspectBytes(adhoc)
	if !ar.Signed || !ar.Adhoc || ar.HardenedRuntime {
		t.Fatalf("unexpected ad-hoc report: %+v", ar)
	}

	// PE32+ unsigned vs signed.
	pe := make([]byte, 0x200)
	pe[0], pe[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(pe[0x3C:0x40], 0x80)
	copy(pe[0x80:0x84], "PE\x00\x00")
	binary.LittleEndian.PutUint16(pe[0x84+16:0x84+18], 0xF0)
	binary.LittleEndian.PutUint16(pe[0x98:0x9A], peMagic64)
	binary.LittleEndian.PutUint32(pe[0x98+108:0x98+112], 16)
	if pr := InspectBytes(pe); pr.Format != "pe" || pr.Signed {
		t.Fatalf("expected unsigned PE, got %+v", pr)
	}

	der := []byte{0x30, 0x03, 0x02, 0x01, 0x05}
	ent := make([]byte, 8+len(der))
	binary.LittleEndian.PutUint32(ent[0:4], uint32(len(ent)))
	binary.LittleEndian.PutUint16(ent[4:6], 0x0200)
	binary.LittleEndian.PutUint16(ent[6:8], winCertPKCS)
	copy(ent[8:], der)
	copy(pe[0x1A0:], ent)
	binary.LittleEndian.PutUint32(pe[0x98+112+32:0x98+112+36], 0x1A0)
	binary.LittleEndian.PutUint32(pe[0x98+112+36:0x98+112+40], uint32(len(ent)))
	p := filepath.Join(t.TempDir(), "signed.exe")
	if err := os.WriteFile(p, pe, 0o600); err != nil {
		t.Fatal(err)
	}
	fr, err := InspectFile(p)
	if err != nil || fr.Format != "pe" || !fr.Signed || fr.SignatureCount != 1 {
		t.Fatalf("expected signed PE from InspectFile, got %+v err=%v", fr, err)
	}

	// Fat universal Mach-O containing x86_64 (HR ON) + arm64 (HR OFF) must report HardenedRuntime=false (worst-case across slices).
	s1 := buildTestMachO(csRuntime, "<plist><dict/></plist>", "TEAM123456", mhExecute)
	binary.LittleEndian.PutUint32(s1[4:8], 0x01000007)
	s2 := buildTestMachO(0, "<plist><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>", "TEAM123456", mhExecute)
	off1 := uint32(8 + 2*20)
	off2 := off1 + uint32(len(s1))
	fat := make([]byte, off2+uint32(len(s2)))
	binary.BigEndian.PutUint32(fat[0:4], fatMagic)
	binary.BigEndian.PutUint32(fat[4:8], 2)
	binary.BigEndian.PutUint32(fat[8:12], 0x01000007)
	binary.BigEndian.PutUint32(fat[16:20], off1)
	binary.BigEndian.PutUint32(fat[20:24], uint32(len(s1)))
	binary.BigEndian.PutUint32(fat[28:32], 0x0100000C)
	binary.BigEndian.PutUint32(fat[36:40], off2)
	binary.BigEndian.PutUint32(fat[40:44], uint32(len(s2)))
	copy(fat[off1:], s1)
	copy(fat[off2:], s2)
	frep := InspectBytes(fat)
	if frep.Format != "macho" || !frep.Signed || frep.HardenedRuntime || len(frep.Arches) != 2 || len(frep.InjectionEntitlements) != 1 {
		t.Fatalf("unexpected Fat Mach-O worst-case report: %+v", frep)
	}
}
