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
// directory metadata are inspected (including reading WIN_CERTIFICATE entries) so memory stays minimal.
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
		rep := inspectPEFile(f, head, st.Size())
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

func inspectPEFile(f *os.File, head []byte, fileSize int64) Report {
	if len(head) < 0x40 || !bytes.HasPrefix(head, []byte("MZ")) {
		return Report{Format: "unknown"}
	}
	peOff := int64(binary.LittleEndian.Uint32(head[0x3C:0x40]))
	if peOff < 0 || peOff > fileSize-26 {
		return Report{Format: "unknown"}
	}
	if peOff+256 > int64(len(head)) {
		hdrLen := int64(4096)
		if fileSize-peOff < hdrLen {
			hdrLen = fileSize - peOff
		}
		if hdrLen < 26 {
			return Report{Format: "unknown"}
		}
		peBuf := make([]byte, hdrLen)
		if _, err := f.ReadAt(peBuf, peOff); err != nil && err != io.EOF {
			return Report{Format: "unknown"}
		}
		return inspectPEFromOffset(peBuf, 0, fileSize, func(off, sz uint64) ([]byte, bool) {
			return readPECertDir(f, fileSize, off, sz)
		})
	}
	return inspectPEFromOffset(head, peOff, fileSize, func(off, sz uint64) ([]byte, bool) {
		return readPECertDir(f, fileSize, off, sz)
	})
}

func readPECertDir(f *os.File, fileSize int64, secOff, secSz uint64) ([]byte, bool) {
	if secOff == 0 || secSz < 8 || secSz > uint64(maxInspectBytes) || fileSize < 0 {
		return nil, false
	}
	uSize := uint64(fileSize)
	if secOff > uSize || secSz > uSize-secOff {
		return nil, false
	}
	buf := make([]byte, secSz)
	if _, err := f.ReadAt(buf, int64(secOff)); err != nil && err != io.EOF {
		return nil, false
	}
	return buf, true
}

func inspectPEFromOffset(buf []byte, peOff, fileSize int64, readCert func(off, sz uint64) ([]byte, bool)) Report {
	rep := Report{Format: "pe"}
	if peOff < 0 || peOff+26 > int64(len(buf)) || string(buf[peOff:peOff+4]) != "PE\x00\x00" {
		return Report{Format: "unknown"}
	}
	optSz := int64(binary.LittleEndian.Uint16(buf[peOff+20 : peOff+22]))
	optOff := peOff + 24
	if optOff+2 > int64(len(buf)) || optOff+optSz > int64(len(buf)) {
		return Report{Format: "unknown"}
	}
	magic := binary.LittleEndian.Uint16(buf[optOff : optOff+2])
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
	if numDDOff+4 > int64(len(buf)) || ddOff+5*8 > int64(len(buf)) {
		return rep
	}
	numDD := binary.LittleEndian.Uint32(buf[numDDOff : numDDOff+4])
	if numDD < 5 {
		return rep
	}
	secOff := uint64(binary.LittleEndian.Uint32(buf[ddOff+32 : ddOff+36]))
	secSz := uint64(binary.LittleEndian.Uint32(buf[ddOff+36 : ddOff+40]))
	if secOff == 0 || secSz < 8 || fileSize < 0 {
		return rep
	}
	uSize := uint64(fileSize)
	if secOff > uSize || secSz > uSize-secOff {
		return rep
	}
	certBytes, ok := readCert(secOff, secSz)
	if !ok {
		return rep
	}
	count := countWinCertPKCS(certBytes)
	rep.Signed = count > 0
	rep.SignatureCount = count
	return rep
}

func countWinCertPKCS(certBytes []byte) int {
	count := 0
	pos := 0
	end := len(certBytes)
	for pos+8 <= end {
		dwLen := uint64(binary.LittleEndian.Uint32(certBytes[pos : pos+4]))
		wType := binary.LittleEndian.Uint16(certBytes[pos+6 : pos+8])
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
	return count
}

func inspectPEHeaders(head []byte, fileSize int64) Report {
	return inspectPEFromOffset(head, int64(binary.LittleEndian.Uint32(head[0x3C:0x40])), fileSize, func(off, sz uint64) ([]byte, bool) {
		return nil, false
	})
}

func inspectPEBytes(data []byte) Report {
	if len(data) < 0x40 || !bytes.HasPrefix(data, []byte("MZ")) {
		return Report{Format: "unknown"}
	}
	peOff := int64(binary.LittleEndian.Uint32(data[0x3C:0x40]))
	return inspectPEFromOffset(data, peOff, int64(len(data)), func(off, sz uint64) ([]byte, bool) {
		dataLen := uint64(len(data))
		if off == 0 || sz < 8 || off > dataLen || sz > dataLen-off {
			return nil, false
		}
		return data[off : off+sz], true
	})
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
	arrayDepth := 0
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
				if dictDepth > 1 && arrayDepth == 0 {
					curKey = ""
				}
			case "array":
				arrayDepth++
				if dictDepth == 1 {
					curKey = ""
				}
			case "key":
				if dictDepth == 1 && arrayDepth == 0 {
					readingKey = true
					curKey = ""
				}
			case "true":
				if dictDepth == 1 && arrayDepth == 0 && curKey != "" {
					out[curKey] = true
					curKey = ""
				}
			case "false", "string", "integer", "real", "date", "data":
				if dictDepth == 1 && arrayDepth == 0 && curKey != "" {
					curKey = ""
				}
			}
		case xml.CharData:
			if readingKey && dictDepth == 1 && arrayDepth == 0 {
				curKey += string(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "key":
				readingKey = false
				curKey = strings.TrimSpace(curKey)
			case "array":
				if arrayDepth > 0 {
					arrayDepth--
				}
				if dictDepth == 1 {
					curKey = ""
				}
			case "dict":
				if dictDepth > 0 {
					dictDepth--
				}
			}
		}
	}
	return out
}
