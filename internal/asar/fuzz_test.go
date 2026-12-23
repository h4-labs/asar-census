package asar

import (
	"encoding/binary"
	"encoding/json"
	"testing"
)

func FuzzOpenBytes(f *testing.F) {
	valid, _ := Build(map[string][]byte{
		"package.json": []byte(`{"name":"demo","main":"main.js"}`),
		"main.js":      []byte(`console.log("hi")`),
	})
	f.Add(valid)
	f.Add([]byte{4, 0, 0, 0, 16, 0, 0, 0, 12, 0, 0, 0, 8, 0, 0, 0, '{', '}'})
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := OpenBytes("fuzz.asar", data)
		if err != nil {
			return
		}
		defer a.Close()
		for _, e := range a.Entries {
			_, _ = a.ReadFile(e, 1024)
		}
	})
}

func TestOpenBytesRejectsMalformedHeaderBounds(t *testing.T) {
	// hdrObjSize (4 GiB) exceeds MaxHeaderBytes+64.
	var huge [20]byte
	binary.LittleEndian.PutUint32(huge[0:4], 4)
	binary.LittleEndian.PutUint32(huge[4:8], 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(huge[8:12], 12)
	binary.LittleEndian.PutUint32(huge[12:16], 2)
	copy(huge[16:], "{}")
	if _, err := OpenBytes("huge.asar", huge[:]); err == nil {
		t.Fatal("expected error for oversized hdrObjSize")
	}

	// hdrObjSize smaller than 8 + hdrJSONLen (overlapping header and data).
	payload := []byte(`{"files":{}}`)
	overlap := make([]byte, 16+len(payload))
	binary.LittleEndian.PutUint32(overlap[0:4], 4)
	binary.LittleEndian.PutUint32(overlap[4:8], 8) // < 8 + 12
	binary.LittleEndian.PutUint32(overlap[8:12], 4)
	binary.LittleEndian.PutUint32(overlap[12:16], uint32(len(payload)))
	copy(overlap[16:], payload)
	if _, err := OpenBytes("overlap.asar", overlap); err == nil {
		t.Fatal("expected error for overlapping hdrObjSize")
	}
}

func TestWalkHeaderSkipsTraversalAndBadOffsets(t *testing.T) {
	hdr := HeaderNode{Files: map[string]*HeaderNode{
		"../escape.js": {Size: 1, Offset: "0"},
		"dir/bad.js":   {Size: 1, Offset: "0"},
		"bad-off.js":   {Size: 5, Offset: "not-a-number"},
		"neg-off.js":   {Size: 5, Offset: "-10"},
		"ok.js":        {Size: 5, Offset: "0"},
	}}
	hdrJSON, _ := json.Marshal(hdr)
	padded := (len(hdrJSON) + 3) &^ 3
	buf := make([]byte, 16+padded+5)
	binary.LittleEndian.PutUint32(buf[0:4], 4)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(8+padded))
	binary.LittleEndian.PutUint32(buf[8:12], uint32(4+padded))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(hdrJSON)))
	copy(buf[16:], hdrJSON)
	copy(buf[16+padded:], "hello")

	a, err := OpenBytes("test.asar", buf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(a.Entries) != 1 || a.Entries[0].Path != "ok.js" {
		t.Fatalf("expected only ok.js entry, got %+v", a.Entries)
	}
}
