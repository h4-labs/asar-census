// Package signing inspects macOS Mach-O LC_CODE_SIGNATURE (Hardened Runtime,
// ad-hoc flags, Team ID, and XML entitlements) and Windows PE Authenticode
// IMAGE_DIRECTORY_ENTRY_SECURITY presence strictly offline with zero dependencies.
package signing

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"io"
	"os"
	"sort"
	"strings"
)

const (
	mhMagic64   uint32 = 0xFEEDFACF
	mhExecute   uint32 = 2
	fatMagic    uint32 = 0xCAFEBABE
	fatMagic64  uint32 = 0xCAFEBABF
	lcCodeSig   uint32 = 0x1D
	peMagic32   uint16 = 0x10B
	peMagic64   uint16 = 0x20B
	winCertPKCS uint16 = 0x0002

	csMagicEmbeddedSig uint32 = 0xFADE0CC0
	csMagicCodeDir     uint32 = 0xFADE0C02
	csMagicEntitle     uint32 = 0xFADE7171

	csSlotCodeDir uint32 = 0x0
	csSlotEntitle uint32 = 0x5
	csSlotAltBase uint32 = 0x1000

	csAdhoc   uint32 = 0x00000002
	csRuntime uint32 = 0x00010000

	maxInspectBytes = 64 << 20 // 64 MiB cap for Mach-O header/sig & PE header reads
)

var injectionEntitlements = []string{
	"com.apple.security.get-task-allow",
	"com.apple.security.cs.debugger",
	"com.apple.security.cs.disable-library-validation",
	"com.apple.security.cs.allow-dyld-environment-variables",
	"com.apple.security.cs.disable-executable-page-protection",
}

// Report summarizes offline code-signing inspection for one PE or Mach-O executable.
type Report struct {
	Path                  string   `json:"path,omitempty"`
	Format                string   `json:"format"` // macho | pe | unknown
	Signed                bool     `json:"signed"`
	Adhoc                 bool     `json:"adhoc,omitempty"`
	HardenedRuntime       bool     `json:"hardenedRuntime,omitempty"`
	TeamID                string   `json:"teamId,omitempty"`
	SigningID             string   `json:"signingId,omitempty"`
	Arches                []string `json:"arches,omitempty"`
	SignatureCount        int      `json:"signatureCount,omitempty"`
	InjectionEntitlements []string `json:"injectionEntitlements,omitempty"`
}

// InspectFile reads a PE or Mach-O executable offline and returns a deterministic signing Report.
// For large PE files (>64 MiB, typical Electron binaries), only the PE headers and certificate
// directory metadata are inspected so memory stays minimal.
func InspectFile(path string) (Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return Report{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Report{}, err
	}
	headLen := int64(4096)
	if st.Size() < headLen {
		headLen = st.Size()
	}
	head := make([]byte, headLen)
	if _, err := io.ReadFull(f, head); err != nil && err != io.ErrUnexpectedEOF {
		return Report{}, err
	}
	if bytes.HasPrefix(head, []byte("MZ")) {
		rep := inspectPEHeaders(head, st.Size())
		rep.Path = path
		return rep, nil
	}
	if st.Size() > maxInspectBytes {
		return Report{Path: path, Format: "unknown"}, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Report{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxInspectBytes+1))
	if err != nil {
		return Report{}, err
	}
	if int64(len(data)) > maxInspectBytes {
		return Report{Path: path, Format: "unknown"}, nil
	}
	rep := InspectBytes(data)
	rep.Path = path
	return rep, nil
}

// InspectBytes parses raw Mach-O (thin 64-bit LE or Fat universal) or PE32/PE32+ signing metadata.
func InspectBytes(data []byte) Report {
	if len(data) < 32 {
		return Report{Format: "unknown"}
	}
	if bytes.HasPrefix(data, []byte("MZ")) {
		return inspectPEBytes(data)
	}
	return inspectMachOBytes(data)
}

func inspectPEHeaders(head []byte, fileSize int64) Report {
	rep := Report{Format: "pe"}
	if len(head) < 0x40 || !bytes.HasPrefix(head, []byte("MZ")) {
		return Report{Format: "unknown"}
	}
	peOff := int64(binary.LittleEndian.Uint32(head[0x3C:0x40]))
	if peOff < 0 || peOff+26 > int64(len(head)) || string(head[peOff:peOff+4]) != "PE\x00\x00" {
		return Report{Format: "unknown"}
	}
	optSz := int64(binary.LittleEndian.Uint16(head[peOff+20 : peOff+22]))
	optOff := peOff + 24
	if optOff+2 > int64(len(head)) || optOff+optSz > int64(len(head)) {
		return Report{Format: "unknown"}
	}
	magic := binary.LittleEndian.Uint16(head[optOff : optOff+2])
	var numDDOff, ddOff int64
	switch magic {
	case peMagic32:
		numDDOff = optOff + 92
		ddOff = optOff + 96
	case peMagic64:
		numDDOff = optOff + 108
		ddOff = optOff + 112
	default:
		return Report{Format: "unknown"}
	}
	if numDDOff+4 > int64(len(head)) || ddOff+5*8 > int64(len(head)) {
		return rep
	}
	numDD := binary.LittleEndian.Uint32(head[numDDOff : numDDOff+4])
	if numDD < 5 {
		return rep
	}
	secOff := int64(binary.LittleEndian.Uint32(head[ddOff+32 : ddOff+36]))
	secSz := int64(binary.LittleEndian.Uint32(head[ddOff+36 : ddOff+40]))
	if secOff > 0 && secSz >= 8 && secOff+secSz <= fileSize {
		rep.Signed = true
		rep.SignatureCount = 1
	}
	return rep
}

func inspectPEBytes(data []byte) Report {
	rep := inspectPEHeaders(data, int64(len(data)))
	if rep.Format != "pe" || !rep.Signed {
		return rep
	}
	peOff := int(binary.LittleEndian.Uint32(data[0x3C:0x40]))
	optOff := peOff + 24
	magic := binary.LittleEndian.Uint16(data[optOff : optOff+2])
	ddOff := optOff + 112
	if magic == peMagic32 {
		ddOff = optOff + 96
	}
	secOff := uint64(binary.LittleEndian.Uint32(data[ddOff+32 : ddOff+36]))
	secSz := uint64(binary.LittleEndian.Uint32(data[ddOff+36 : ddOff+40]))
	dataLen := uint64(len(data))
	if secOff == 0 || secSz < 8 || secOff > dataLen || secSz > dataLen-secOff {
		rep.Signed = false
		rep.SignatureCount = 0
		return rep
	}
	count := 0
	pos := int(secOff)
	end := int(secOff + secSz)
	for pos+8 <= end {
		dwLen := uint64(binary.LittleEndian.Uint32(data[pos : pos+4]))
		wType := binary.LittleEndian.Uint16(data[pos+6 : pos+8])
		if dwLen < 8 || dwLen > uint64(end-pos) {
			break
		}
		if wType == winCertPKCS {
			count++
		}
		step := (dwLen + 7) &^ 7
		if step > uint64(end-pos) {
			break
		}
		pos += int(step)
	}
	rep.Signed = count > 0
	rep.SignatureCount = count
	return rep
}

type machoSlice struct {
	arch   string
	signed bool
	adhoc  bool
	hr     bool
	teamID string
	signID string
	inj    []string
}

func inspectMachOBytes(data []byte) Report {
	beMagic := binary.BigEndian.Uint32(data[0:4])
	var slices []machoSlice
	if beMagic == fatMagic || beMagic == fatMagic64 {
		nfat := binary.BigEndian.Uint32(data[4:8])
		if nfat >= 1 && nfat <= 16 {
			pos := 8
			for i := uint32(0); i < nfat; i++ {
				var cpu uint32
				var off, sz uint64
				if beMagic == fatMagic {
					if pos+20 > len(data) {
						break
					}
					cpu = binary.BigEndian.Uint32(data[pos : pos+4])
					off = uint64(binary.BigEndian.Uint32(data[pos+8 : pos+12]))
					sz = uint64(binary.BigEndian.Uint32(data[pos+12 : pos+16]))
					pos += 20
				} else {
					if pos+32 > len(data) {
						break
					}
					cpu = binary.BigEndian.Uint32(data[pos : pos+4])
					off = binary.BigEndian.Uint64(data[pos+8 : pos+16])
					sz = binary.BigEndian.Uint64(data[pos+16 : pos+24])
					pos += 32
				}
				dataLen := uint64(len(data))
				if off <= dataLen && sz >= 32 && sz <= dataLen-off {
					if sl, ok := parseMachOSlice(data[off:off+sz], cpu); ok {
						slices = append(slices, sl)
					}
				}
			}
		}
	} else {
		if sl, ok := parseMachOSlice(data, 0); ok {
			slices = append(slices, sl)
		}
	}
	if len(slices) == 0 {
		return Report{Format: "unknown"}
	}

	rep := Report{
		Format:          "macho",
		Signed:          true,
		HardenedRuntime: true,
	}
	injSet := map[string]bool{}
	for _, sl := range slices {
		rep.Arches = append(rep.Arches, sl.arch)
		if !sl.signed {
			rep.Signed = false
			rep.HardenedRuntime = false
		}
		if sl.adhoc {
			rep.Adhoc = true
		}
		if !sl.hr {
			rep.HardenedRuntime = false
		}
		if rep.TeamID == "" && sl.teamID != "" {
			rep.TeamID = sl.teamID
		}
		if rep.SigningID == "" && sl.signID != "" {
			rep.SigningID = sl.signID
		}
		for _, k := range sl.inj {
			injSet[k] = true
		}
	}
	if len(injSet) > 0 {
		for k := range injSet {
			rep.InjectionEntitlements = append(rep.InjectionEntitlements, k)
		}
		sort.Strings(rep.InjectionEntitlements)
	}
	return rep
}

func archName(cpu uint32) string {
	switch cpu {
	case 0x01000007:
		return "x86_64"
	case 0x0100000C:
		return "arm64"
	default:
		return "other"
	}
}

func parseMachOSlice(slice []byte, expectedCPU uint32) (machoSlice, bool) {
	if len(slice) < 32 {
		return machoSlice{}, false
	}
	magic := binary.LittleEndian.Uint32(slice[0:4])
	if magic != mhMagic64 {
		return machoSlice{}, false
	}
	cpu := binary.LittleEndian.Uint32(slice[4:8])
	if expectedCPU != 0 && cpu != expectedCPU {
		return machoSlice{}, false
	}
	ftype := binary.LittleEndian.Uint32(slice[12:16])
	// Only inspect Mach-O executables (MH_EXECUTE=2); skip dylibs/bundles that lack independent entitlements.
	if ftype != mhExecute {
		return machoSlice{}, false
	}
	ncmds := binary.LittleEndian.Uint32(slice[16:20])
	sizeofcmds := int(binary.LittleEndian.Uint32(slice[20:24]))
	cmdEnd := 32 + sizeofcmds
	if cmdEnd > len(slice) || sizeofcmds < 0 {
		cmdEnd = len(slice)
	}
	out := machoSlice{arch: archName(cpu)}
	pos := 32
	for i := uint32(0); i < ncmds && pos+8 <= cmdEnd; i++ {
		cmd := binary.LittleEndian.Uint32(slice[pos : pos+4])
		cmdSz := int(binary.LittleEndian.Uint32(slice[pos+4 : pos+8]))
		if cmdSz < 8 || pos+cmdSz > cmdEnd {
			break
		}
		if cmd == lcCodeSig && cmdSz >= 16 {
			sigOff := uint64(binary.LittleEndian.Uint32(slice[pos+8 : pos+12]))
			sigSz := uint64(binary.LittleEndian.Uint32(slice[pos+12 : pos+16]))
			slLen := uint64(len(slice))
			if sigOff > 0 && sigOff <= slLen && sigSz >= 12 && sigSz <= slLen-sigOff {
				parseSuperBlob(slice[sigOff:sigOff+sigSz], &out)
			}
			break
		}
		pos += cmdSz
	}
	return out, true
}

func parseSuperBlob(sb []byte, out *machoSlice) {
	if len(sb) < 12 || binary.BigEndian.Uint32(sb[0:4]) != csMagicEmbeddedSig {
		return
	}
	totalLen := int(binary.BigEndian.Uint32(sb[4:8]))
	if totalLen > len(sb) || totalLen < 12 {
		totalLen = len(sb)
	}
	count := int(binary.BigEndian.Uint32(sb[8:12]))
	if count < 0 || count > 256 || 12+count*8 > totalLen {
		return
	}
	foundCD := false
	bestHashType := byte(0)
	for i := 0; i < count; i++ {
		slotType := binary.BigEndian.Uint32(sb[12+i*8 : 16+i*8])
		slotOffU := uint64(binary.BigEndian.Uint32(sb[16+i*8 : 20+i*8]))
		if slotOffU > uint64(totalLen) || uint64(totalLen)-slotOffU < 8 {
			continue
		}
		slotOff := int(slotOffU)
		bm := binary.BigEndian.Uint32(sb[slotOff : slotOff+4])
		blU := uint64(binary.BigEndian.Uint32(sb[slotOff+4 : slotOff+8]))
		if blU < 8 || blU > uint64(totalLen-slotOff) {
			continue
		}
		bl := int(blU)
		blob := sb[slotOff : slotOff+bl]
		if (slotType == csSlotCodeDir || (slotType >= csSlotAltBase && slotType < csSlotAltBase+6)) && bm == csMagicCodeDir && len(blob) >= 44 {
			ver := binary.BigEndian.Uint32(blob[8:12])
			flags := binary.BigEndian.Uint32(blob[12:16])
			identOff := int(binary.BigEndian.Uint32(blob[20:24]))
			hashType := blob[37]
			if !foundCD || (hashType == 2 && bestHashType != 2) {
				foundCD = true
				bestHashType = hashType
				out.signed = true
				out.adhoc = (flags & csAdhoc) != 0
				out.hr = (flags & csRuntime) != 0
				out.signID = readCStr(blob, identOff)
				if ver >= 0x20200 && len(blob) >= 52 {
					teamOff := int(binary.BigEndian.Uint32(blob[48:52]))
					if teamOff > 0 {
						out.teamID = readCStr(blob, teamOff)
					}
				}
			}
		} else if slotType == csSlotEntitle && bm == csMagicEntitle {
			trueKeys := parseXMLPlistTrueKeys(blob[8:])
			for _, k := range injectionEntitlements {
				if trueKeys[k] {
					out.inj = append(out.inj, k)
				}
			}
		}
	}
}

func readCStr(buf []byte, off int) string {
	if off <= 0 || off >= len(buf) {
		return ""
	}
	end := bytes.IndexByte(buf[off:], 0)
	if end < 0 {
		return string(buf[off:])
	}
	return string(buf[off : off+end])
}

func parseXMLPlistTrueKeys(data []byte) map[string]bool {
	out := map[string]bool{}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dictDepth := 0
	var curKey string
	readingKey := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				dictDepth++
			case "key":
				if dictDepth == 1 {
					readingKey = true
					curKey = ""
				}
			case "true":
				if dictDepth == 1 && curKey != "" {
					out[curKey] = true
					curKey = ""
				}
			case "false", "string", "integer", "real", "date", "data":
				if dictDepth == 1 && curKey != "" {
					curKey = ""
				}
			}
		case xml.CharData:
			if readingKey && dictDepth == 1 {
				curKey += string(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "key":
				readingKey = false
				curKey = strings.TrimSpace(curKey)
			case "dict":
				dictDepth--
			}
		}
	}
	return out
}
