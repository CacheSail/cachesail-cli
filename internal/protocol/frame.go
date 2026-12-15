package protocol

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// ProtocolName identifies the HTTP Upgrade sub-protocol spoken between Edge and tenant VM :9998.
	ProtocolName = "cachesail-tunnel/1.0"

	// HeaderSize is the fixed 7-byte Big-Endian binary header: [type:1][streamId:2][payloadLen:4].
	HeaderSize = 7

	// MaxFramePayload enforces a 64 KiB cap per frame.
	MaxFramePayload = 65536
)

const (
	FrameOpenTCP       byte = 0x01
	FrameOpenOK        byte = 0x02
	FrameData          byte = 0x03
	FrameClose         byte = 0x04
	FrameStreamErr     byte = 0x05
	FramePTYResize     byte = 0x06
	FrameShellExit     byte = 0x07
	FrameKeepalivePing byte = 0x08
	FrameKeepalivePong byte = 0x09
)

// Frame represents a single multiplexed cachesail-tunnel/1.0 binary message.
type Frame struct {
	Type     byte
	StreamID uint16
	Payload  []byte
}

// Encode serializes a Frame into its binary wire format.
func Encode(f Frame) ([]byte, error) {
	if len(f.Payload) > MaxFramePayload {
		return nil, fmt.Errorf("tunnel frame payload %d exceeds maximum %d bytes", len(f.Payload), MaxFramePayload)
	}
	buf := make([]byte, HeaderSize+len(f.Payload))
	buf[0] = f.Type
	binary.BigEndian.PutUint16(buf[1:3], f.StreamID)
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(f.Payload)))
	if len(f.Payload) > 0 {
		copy(buf[HeaderSize:], f.Payload)
	}
	return buf, nil
}

// DecodeAll parses all concatenated binary frames inside a single WebSocket binary payload.
func DecodeAll(raw []byte) ([]Frame, error) {
	frames := make([]Frame, 0, 1)
	offset := 0
	for offset < len(raw) {
		if len(raw)-offset < HeaderSize {
			return nil, fmt.Errorf("truncated tunnel frame header (%d bytes remaining)", len(raw)-offset)
		}
		frameType := raw[offset]
		streamID := binary.BigEndian.Uint16(raw[offset+1 : offset+3])
		payloadLen := int(binary.BigEndian.Uint32(raw[offset+3 : offset+7]))
		if payloadLen < 0 || payloadLen > MaxFramePayload {
			return nil, fmt.Errorf("invalid tunnel frame payload length %d", payloadLen)
		}
		if len(raw)-offset < HeaderSize+payloadLen {
			return nil, io.ErrUnexpectedEOF
		}
		var payload []byte
		if payloadLen > 0 {
			payload = make([]byte, payloadLen)
			copy(payload, raw[offset+HeaderSize:offset+HeaderSize+payloadLen])
		}
		frames = append(frames, Frame{
			Type:     frameType,
			StreamID: streamID,
			Payload:  payload,
		})
		offset += HeaderSize + payloadLen
	}
	return frames, nil
}

// EncodePTYResize builds a FramePTYResize payload encoding cols and rows in Big-Endian uint16.
func EncodePTYResize(cols, rows int) ([]byte, error) {
	if cols < 20 {
		cols = 20
	} else if cols > 500 {
		cols = 500
	}
	if rows < 5 {
		rows = 5
	} else if rows > 200 {
		rows = 200
	}
	payload := make([]byte, 4)
	binary.BigEndian.PutUint16(payload[0:2], uint16(cols))
	binary.BigEndian.PutUint16(payload[2:4], uint16(rows))
	return Encode(Frame{
		Type:     FramePTYResize,
		StreamID: 1,
		Payload:  payload,
	})
}

// DecodeShellExit extracts a signed int32 Big-Endian exit code from FrameShellExit payload.
func DecodeShellExit(payload []byte) (int, error) {
	if len(payload) != 4 {
		return 1, fmt.Errorf("invalid shell exit payload length %d", len(payload))
	}
	return int(int32(binary.BigEndian.Uint32(payload))), nil
}
