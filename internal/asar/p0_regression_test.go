package asar

import "testing"

func TestOpenBytes_RejectsTruncatedOversizedHeaderWithoutAlloc(t *testing.T) {
	// Claims 64 MiB JSON header in a 16-byte buffer.
	crafted := []byte{
		0x04, 0x00, 0x00, 0x00,
		0x40, 0x00, 0x00, 0x04,
		0x3c, 0x00, 0x00, 0x04,
		0x00, 0x00, 0x00, 0x04,
	}
	if _, err := OpenBytes("crafted.asar", crafted); err == nil {
		t.Fatal("expected error for truncated oversized ASAR header")
	}
}
