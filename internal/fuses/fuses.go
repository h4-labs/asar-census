package fuses

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Sentinel is the official Electron fuse wire marker embedded in PE/ELF/Mach-O binaries.
var Sentinel = []byte("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX")

// FuseState describes the state of a single fuse byte in the Electron fuse wire.
type FuseState string

const (
	StateDisable FuseState = "DISABLED" // '0' (0x30)
	StateEnable  FuseState = "ENABLED"  // '1' (0x31)
	StateRemoved FuseState = "REMOVED"  // 'r' (0x72)
	StateInherit FuseState = "INHERIT"  // 'i' (0x69)
	StateUnknown FuseState = "UNKNOWN"
)

// FuseInfo records one decoded fuse slot.
type FuseInfo struct {
	Index int       `json:"index"`
	Name  string    `json:"name"`
	Raw   byte      `json:"raw"`
	State FuseState `json:"state"`
}

// FuseReport holds decoded Electron fuse wire metadata and detected Electron version.
type FuseReport struct {
	BinaryPath      string               `json:"binaryPath"`
	Found           bool                 `json:"found"`
	Offset          int64                `json:"offset,omitempty"`
	WireVersion     int                  `json:"wireVersion,omitempty"`
	WireLength      int                  `json:"wireLength,omitempty"`
	ElectronVersion string               `json:"electronVersion,omitempty"`
	VersionFromUA   bool                 `json:"versionFromUA,omitempty"`
	Fuses           []FuseInfo           `json:"fuses,omitempty"`
	ByName          map[string]FuseState `json:"byName,omitempty"`
	Slices          []FuseReport         `json:"slices,omitempty"` // additional distinct fuse wires (e.g. universal Mach-O)
}

// Official Electron Fuse V1 slot order (indices 0..8).
var fuseV1Names = []string{
	"RunAsNode",
	"EnableCookieEncryption",
	"EnableNodeOptionsEnvironmentVariable",
	"EnableNodeCliInspectArguments",
	"EnableEmbeddedAsarIntegrityValidation",
	"OnlyLoadAppFromAsar",
	"LoadBrowserProcessSpecificV8Snapshot",
	"GrantFileProtocolExtraPrivileges",
	"WasmTrapHandlers",
}

var (
	reElectronVer = regexp.MustCompile(`Electron/(\d{1,3}\.\d{1,3}\.\d{1,3})`)
	reElectronUA  = regexp.MustCompile(`Chrome/\d{1,3}\.\d+\.\d+\.\d+\s+Electron/(\d{1,3}\.\d{1,3}\.\d{1,3})`)
)

func detectElectronVersion(data []byte) (ver string, fromUA bool) {
	if m := reElectronUA.FindSubmatch(data); len(m) == 2 {
		return string(m[1]), true
	}
	for _, m := range reElectronVer.FindAllSubmatch(data, 16) {
		if len(m) == 2 {
			parts := strings.Split(string(m[1]), ".")
			if maj, err := strconv.Atoi(parts[0]); err == nil && maj >= 1 {
				return string(m[1]), false
			}
		}
	}
	return "", false
}

// DecodeWire decodes the fuse wire immediately following Sentinel.
func DecodeWire(after []byte) (wireVersion, wireLen int, fuses []FuseInfo, byName map[string]FuseState, ok bool) {
	if len(after) < 2 {
		return 0, 0, nil, nil, false
	}
	wireVersion = int(after[0])
	wireLen = int(after[1])
	if wireVersion != 1 || wireLen <= 0 || wireLen > 64 || len(after) < 2+wireLen {
		return wireVersion, wireLen, nil, nil, false
	}
	byName = make(map[string]FuseState, wireLen)
	fuses = make([]FuseInfo, 0, wireLen)
	for i := 0; i < wireLen; i++ {
		raw := after[2+i]
		var st FuseState
		switch raw {
		case '0':
			st = StateDisable
		case '1':
			st = StateEnable
		case 'r':
			st = StateRemoved
		case 'i':
			st = StateInherit
		default:
			st = StateUnknown
		}
		name := fmt.Sprintf("Fuse_%d", i)
		if i < len(fuseV1Names) {
			name = fuseV1Names[i]
		}
		fuses = append(fuses, FuseInfo{Index: i, Name: name, Raw: raw, State: st})
		byName[name] = st
	}
	return wireVersion, wireLen, fuses, byName, true
}

// ScanBytes scans an in-memory binary buffer for all valid Electron fuse wires
// (skipping decoy/invalid sentinel matches and capturing universal Mach-O slices)
// and the embedded Electron version string.
func ScanBytes(name string, data []byte) FuseReport {
	rep := FuseReport{BinaryPath: name}
	pos := 0
	for pos < len(data) {
		rel := bytes.Index(data[pos:], Sentinel)
		if rel < 0 {
			break
		}
		abs := pos + rel
		after := data[abs+len(Sentinel):]
		if ver, wlen, fs, byName, ok := DecodeWire(after); ok {
			if !rep.Found {
				rep.Found = true
				rep.Offset = int64(abs)
				rep.WireVersion = ver
				rep.WireLength = wlen
				rep.Fuses = fs
				rep.ByName = byName
			} else if int64(abs) > rep.Offset+64 && len(rep.Slices) < 16 {
				rep.Slices = append(rep.Slices, FuseReport{
					BinaryPath:  name,
					Found:       true,
					Offset:      int64(abs),
					WireVersion: ver,
					WireLength:  wlen,
					Fuses:       fs,
					ByName:      byName,
				})
			}
		}
		pos = abs + len(Sentinel)
	}
	if ver, isUA := detectElectronVersion(data); ver != "" {
		rep.ElectronVersion = ver
		rep.VersionFromUA = isUA
	}
	return rep
}

// ScanFile streams a binary file in overlapping 4 MiB chunks to locate all valid Electron
// fuse wires (including secondary slices in universal Mach-O binaries) and version strings
// without loading multi-hundred-MB binaries into RAM.
func ScanFile(path string) (FuseReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return FuseReport{}, err
	}
	defer f.Close()

	rep := FuseReport{BinaryPath: path}
	seenOffsets := make(map[int64]bool)
	const chunkSize = 4 << 20
	const overlap = 128
	buf := make([]byte, chunkSize+overlap)
	var baseOffset int64
	carry := 0
	verFromUA := false

	for {
		n, rerr := f.Read(buf[carry : carry+chunkSize])
		total := carry + n
		if total > 0 {
			window := buf[:total]
			pos := 0
			for pos < len(window) {
				rel := bytes.Index(window[pos:], Sentinel)
				if rel < 0 {
					break
				}
				abs := baseOffset + int64(pos+rel)
				after := window[pos+rel+len(Sentinel):]
				if !seenOffsets[abs] {
					if ver, wlen, fs, byName, ok := DecodeWire(after); ok {
						seenOffsets[abs] = true
						if !rep.Found {
							rep.Found = true
							rep.Offset = abs
							rep.WireVersion = ver
							rep.WireLength = wlen
							rep.Fuses = fs
							rep.ByName = byName
						} else if abs > rep.Offset+64 && len(rep.Slices) < 16 {
							rep.Slices = append(rep.Slices, FuseReport{
								BinaryPath:  path,
								Found:       true,
								Offset:      abs,
								WireVersion: ver,
								WireLength:  wlen,
								Fuses:       fs,
								ByName:      byName,
							})
						}
					}
				}
				pos += rel + len(Sentinel)
			}
			if !verFromUA {
				if ver, isUA := detectElectronVersion(window); ver != "" && (isUA || rep.ElectronVersion == "") {
					rep.ElectronVersion = ver
					verFromUA = isUA
					rep.VersionFromUA = isUA
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rep, rerr
		}
		if total > overlap {
			copy(buf[:overlap], buf[total-overlap:total])
			baseOffset += int64(total - overlap)
			carry = overlap
		} else {
			carry = total
		}
	}
	return rep, nil
}

// IsVulnerableToCVE202670597 checks whether an Electron semver precedes the patched
// releases (39.8.8, 40.9.0, 41.2.1) for the PID-recycling fuse bypass advisory.
func IsVulnerableToCVE202670597(ver string) bool {
	parts := strings.Split(strings.TrimSpace(ver), ".")
	if len(parts) != 3 {
		return false
	}
	maj, e1 := strconv.Atoi(parts[0])
	min, e2 := strconv.Atoi(parts[1])
	pat, e3 := strconv.Atoi(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || maj <= 0 {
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
