package protocol

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestEncodeAndDecodeAllRoundTrip(t *testing.T) {
	f1, err := Encode(Frame{Type: FrameOpenTCP, StreamID: 42})
	if err != nil {
		t.Fatalf("Encode f1 failed: %v", err)
	}
	f2, err := Encode(Frame{Type: FrameData, StreamID: 42, Payload: []byte("SELECT 1;\n")})
	if err != nil {
		t.Fatalf("Encode f2 failed: %v", err)
	}
	f3, err := EncodePTYResize(140, 48)
	if err != nil {
		t.Fatalf("EncodePTYResize failed: %v", err)
	}

	combined := append(append(f1, f2...), f3...)
	decoded, err := DecodeAll(combined)
	if err != nil {
		t.Fatalf("DecodeAll failed: %v", err)
	}
	if len(decoded) != 3 {
		t.Fatalf("expected 3 frames, got %d", len(decoded))
	}

	if decoded[0].Type != FrameOpenTCP || decoded[0].StreamID != 42 || len(decoded[0].Payload) != 0 {
		t.Fatalf("unexpected frame 0: %+v", decoded[0])
	}
	if decoded[1].Type != FrameData || decoded[1].StreamID != 42 || !bytes.Equal(decoded[1].Payload, []byte("SELECT 1;\n")) {
		t.Fatalf("unexpected frame 1: %+v", decoded[1])
	}
	if decoded[2].Type != FramePTYResize || decoded[2].StreamID != 1 || len(decoded[2].Payload) != 4 {
		t.Fatalf("unexpected frame 2: %+v", decoded[2])
	}
	cols := binary.BigEndian.Uint16(decoded[2].Payload[0:2])
	rows := binary.BigEndian.Uint16(decoded[2].Payload[2:4])
	if cols != 140 || rows != 48 {
		t.Fatalf("expected 140x48, got %dx%d", cols, rows)
	}
}

func TestEncodeRejectsOversizedPayload(t *testing.T) {
	oversized := make([]byte, MaxFramePayload+1)
	if _, err := Encode(Frame{Type: FrameData, StreamID: 1, Payload: oversized}); err == nil {
		t.Fatalf("expected error for oversized frame payload")
	}
}

func TestDecodeShellExitSignedInt32(t *testing.T) {
	buf := make([]byte, 4)
	code := -15
	binary.BigEndian.PutUint32(buf, uint32(int32(code)))
	got, err := DecodeShellExit(buf)
	if err != nil {
		t.Fatalf("DecodeShellExit failed: %v", err)
	}
	if got != -15 {
		t.Fatalf("expected -15, got %d", got)
	}
}
