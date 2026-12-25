package asar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
)

const (
	MaxHeaderBytes  = 64 << 20 // 64 MiB cap on ASAR header JSON
	MaxFileRead     = 4 << 20  // 4 MiB cap per inspected text file
	maxHeaderDepth  = 64
	maxHeaderCounts = 200000
)

// HeaderNode represents a directory or file entry inside an ASAR JSON header.
type HeaderNode struct {
	Files      map[string]*HeaderNode `json:"files,omitempty"`
	Size       int64                  `json:"size,omitempty"`
	Offset     string                 `json:"offset,omitempty"`
	Unpacked   bool                   `json:"unpacked,omitempty"`
	Executable bool                   `json:"executable,omitempty"`
	Link       string                 `json:"link,omitempty"`
	Integrity  *IntegrityInfo         `json:"integrity,omitempty"`
}

// IntegrityInfo mirrors Electron's ASAR SHA-256 block integrity metadata.
type IntegrityInfo struct {
	Algorithm string   `json:"algorithm,omitempty"`
	Hash      string   `json:"hash,omitempty"`
	BlockSize int      `json:"blockSize,omitempty"`
	Blocks    []string `json:"blocks,omitempty"`
}

// FileEntry flattens a single file entry from the ASAR index.
type FileEntry struct {
	Path         string
	Offset       int64
	Size         int64
	Unpacked     bool
	HasIntegrity bool
}

// Archive provides read-only random access to files inside an Electron app.asar file.
type Archive struct {
	Path       string
	DataOffset int64
	HeaderHash string // SHA-256 hex digest of raw header JSON bytes (ElectronAsarIntegrity)
	Header     HeaderNode
	Entries    []FileEntry
	UnpackedN  int
	file       *os.File
	buf        []byte // optional in-memory backing (tests/demo)
}

// Close closes the underlying file handle if opened from disk.
func (a *Archive) Close() error {
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		return err
	}
	return nil
}

// Open parses an app.asar archive from disk without extracting it.
func Open(asarPath string) (*Archive, error) {
	f, err := os.Open(asarPath)
	if err != nil {
		return nil, err
	}
	a, err := parseReader(asarPath, f, nil)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return a, nil
}

// OpenBytes parses an in-memory app.asar archive (useful for unit tests and offline demos).
func OpenBytes(name string, data []byte) (*Archive, error) {
	return parseReader(name, bytes.NewReader(data), data)
}

func parseReader(name string, r io.ReaderAt, mem []byte) (*Archive, error) {
	// Chromium Pickle header layout:
	//   [0..4]   uint32 payload size (always 4)
	//   [4..8]   uint32 header_object_size (aligned pickle size)
	//   [8..12]  uint32 header_size
	//   [12..16] uint32 header_json_len
	//   [16..]   header JSON bytes (followed by alignment padding up to 8 + header_object_size)
	var pre [16]byte
	if _, err := r.ReadAt(pre[:], 0); err != nil {
		return nil, fmt.Errorf("asar: read header prefix: %w", err)
	}
	sizePickleLen := binary.LittleEndian.Uint32(pre[0:4])
	hdrObjSize := binary.LittleEndian.Uint32(pre[4:8])
	hdrSize := binary.LittleEndian.Uint32(pre[8:12])
	hdrJSONLen := binary.LittleEndian.Uint32(pre[12:16])
	if sizePickleLen != 4 || hdrObjSize < 8 || hdrSize < 4 || hdrSize > hdrObjSize || hdrJSONLen == 0 || hdrJSONLen > MaxHeaderBytes || uint64(hdrSize) < 4+uint64(hdrJSONLen) || uint64(hdrObjSize) > uint64(MaxHeaderBytes)+64 || uint64(hdrObjSize) < 8+uint64(hdrJSONLen) {
		return nil, fmt.Errorf("asar: invalid or oversized header (pickle=%d obj=%d hdr=%d json=%d)", sizePickleLen, hdrObjSize, hdrSize, hdrJSONLen)
	}
	var totalSize int64 = -1
	if mem != nil {
		totalSize = int64(len(mem))
	} else if f, ok := r.(*os.File); ok {
		if st, err := f.Stat(); err == nil {
			totalSize = st.Size()
		}
	}
	if totalSize >= 0 && 16+int64(hdrJSONLen) > totalSize {
		return nil, fmt.Errorf("asar: truncated header JSON (need %d bytes, have %d)", 16+int64(hdrJSONLen), totalSize)
	}
	jsonBuf := make([]byte, hdrJSONLen)
	if _, err := r.ReadAt(jsonBuf, 16); err != nil {
		return nil, fmt.Errorf("asar: read header JSON: %w", err)
	}
	var root HeaderNode
	if err := json.Unmarshal(jsonBuf, &root); err != nil {
		return nil, fmt.Errorf("asar: parse header JSON: %w", err)
	}
	hdrSum := sha256.Sum256(jsonBuf)
	a := &Archive{
		Path:       name,
		DataOffset: int64(8 + hdrObjSize),
		HeaderHash: hex.EncodeToString(hdrSum[:]),
		Header:     root,
		buf:        mem,
	}
	if f, ok := r.(*os.File); ok {
		a.file = f
	}
	walkHeader("", &root, &a.Entries, &a.UnpackedN, 0)
	return a, nil
}

func walkHeader(prefix string, node *HeaderNode, out *[]FileEntry, unpacked *int, depth int) {
	if node == nil || len(node.Files) == 0 || depth > maxHeaderDepth || len(*out) >= maxHeaderCounts {
		return
	}
	names := make([]string, 0, len(node.Files))
	for name := range node.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		child := node.Files[name]
		if len(*out) >= maxHeaderCounts {
			return
		}
		if child == nil || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
			continue
		}
		full := name
		if prefix != "" {
			full = path.Join(prefix, name)
		}
		if child.Files != nil {
			walkHeader(full, child, out, unpacked, depth+1)
			continue
		}
		if child.Link != "" || child.Size < 0 {
			continue
		}
		var off int64
		if child.Offset != "" {
			parsed, err := strconv.ParseInt(child.Offset, 10, 64)
			if err != nil || parsed < 0 {
				continue
			}
			off = parsed
		}
		if child.Unpacked {
			*unpacked++
		}
		*out = append(*out, FileEntry{
			Path:         full,
			Offset:       off,
			Size:         child.Size,
			Unpacked:     child.Unpacked,
			HasIntegrity: child.Integrity != nil && child.Integrity.Hash != "",
		})
	}
}

// ReadFile reads a single packed file from the archive (capped at maxBytes).
func (a *Archive) ReadFile(entry FileEntry, maxBytes int64) ([]byte, error) {
	if entry.Unpacked {
		return nil, fmt.Errorf("asar: entry %q is unpacked", entry.Path)
	}
	if entry.Size < 0 || entry.Offset < 0 || a.DataOffset < 0 || entry.Offset > math.MaxInt64-a.DataOffset {
		return nil, fmt.Errorf("asar: invalid entry bounds for %q", entry.Path)
	}
	if maxBytes <= 0 {
		maxBytes = MaxFileRead
	}
	readLen := entry.Size
	if readLen > maxBytes {
		readLen = maxBytes
	}
	start := a.DataOffset + entry.Offset
	if start > math.MaxInt64-readLen {
		return nil, fmt.Errorf("asar: entry %q offset overflow", entry.Path)
	}
	if a.buf != nil {
		if start < 0 || start+readLen > int64(len(a.buf)) {
			return nil, fmt.Errorf("asar: entry %q exceeds archive size", entry.Path)
		}
		out := make([]byte, readLen)
		copy(out, a.buf[start:start+readLen])
		return out, nil
	}
	if a.file == nil {
		return nil, fmt.Errorf("asar: archive closed")
	}
	out := make([]byte, readLen)
	n, err := a.file.ReadAt(out, start)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return out[:n], nil
}

// Build constructs a valid in-memory ASAR archive from path->content pairs (for tests and demos).
func Build(files map[string][]byte) ([]byte, error) {
	root := HeaderNode{Files: map[string]*HeaderNode{}}
	var payload bytes.Buffer
	for rel, content := range files {
		clean := strings.TrimPrefix(path.Clean("/"+rel), "/")
		parts := strings.Split(clean, "/")
		cur := &root
		for _, dir := range parts[:len(parts)-1] {
			if cur.Files[dir] == nil {
				cur.Files[dir] = &HeaderNode{Files: map[string]*HeaderNode{}}
			}
			cur = cur.Files[dir]
		}
		off := payload.Len()
		payload.Write(content)
		cur.Files[parts[len(parts)-1]] = &HeaderNode{
			Size:   int64(len(content)),
			Offset: strconv.Itoa(off),
		}
	}
	hdrJSON, err := json.Marshal(root)
	if err != nil {
		return nil, err
	}
	jsonLen := len(hdrJSON)
	// Align JSON payload to 4 bytes per Chromium Pickle convention.
	paddedLen := (jsonLen + 3) &^ 3
	hdrObjSize := uint32(4 + 4 + paddedLen)
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	_ = binary.Write(&out, binary.LittleEndian, hdrObjSize)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4+paddedLen))
	_ = binary.Write(&out, binary.LittleEndian, uint32(jsonLen))
	out.Write(hdrJSON)
	if paddedLen > jsonLen {
		out.Write(make([]byte, paddedLen-jsonLen))
	}
	out.Write(payload.Bytes())
	return out.Bytes(), nil
}
