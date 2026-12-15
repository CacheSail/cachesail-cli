package tunnel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cachesail/cachesail-cli/internal/protocol"
	"github.com/gorilla/websocket"
)

func TestTunnelMultiplexesConcurrentTcpStreams(t *testing.T) {
	upgrader := websocket.Upgrader{}
	var ticketSeen string

	mockEdge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ticketSeen = r.Header.Get("X-CacheSail-Tunnel-Ticket")
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade error: %v", err)
			return
		}
		defer conn.Close()

		var writeMu sync.Mutex
		send := func(f protocol.Frame) {
			encoded, err := protocol.Encode(f)
			if err != nil {
				t.Errorf("encode error: %v", err)
				return
			}
			writeMu.Lock()
			defer writeMu.Unlock()
			_ = conn.WriteMessage(websocket.BinaryMessage, encoded)
		}

		for {
			msgType, payload, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if msgType != websocket.BinaryMessage {
				continue
			}
			frames, err := protocol.DecodeAll(payload)
			if err != nil {
				t.Errorf("decode error: %v", err)
				return
			}
			for _, f := range frames {
				switch f.Type {
				case protocol.FrameOpenTCP:
					send(protocol.Frame{Type: protocol.FrameOpenOK, StreamID: f.StreamID})
				case protocol.FrameData:
					// Echo uppercase back to prove per-stream routing fidelity.
					upper := bytes.ToUpper(f.Payload)
					send(protocol.Frame{Type: protocol.FrameData, StreamID: f.StreamID, Payload: upper})
				case protocol.FrameClose:
					send(protocol.Frame{Type: protocol.FrameClose, StreamID: f.StreamID})
				case protocol.FrameKeepalivePing:
					send(protocol.Frame{Type: protocol.FrameKeepalivePong, StreamID: 0})
				}
			}
		}
	}))
	defer mockEdge.Close()

	wsURL := "ws" + strings.TrimPrefix(mockEdge.URL, "http")
	ln, err := ListenLocal("127.0.0.1", 0)
	if err != nil {
		t.Fatalf("ListenLocal failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, Options{
			EdgeWsURL: wsURL,
			Ticket:    "abc123ticket",
			Listener:  ln,
			OnReady:   func(addr string) { readyCh <- addr },
			LogStderr: io.Discard,
		})
	}()

	var listenAddr string
	select {
	case listenAddr = <-readyCh:
	case err := <-errCh:
		t.Fatalf("tunnel exited early: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tunnel ready")
	}

	// Open 4 simultaneous TCP streams simulating pgAdmin connection pool.
	const numStreams = 4
	var wg sync.WaitGroup
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", listenAddr, 2*time.Second)
			if err != nil {
				t.Errorf("client %d dial failed: %v", idx, err)
				return
			}
			defer c.Close()

			msg := fmt.Sprintf("query-from-client-%d\n", idx)
			if _, err := c.Write([]byte(msg)); err != nil {
				t.Errorf("client %d write failed: %v", idx, err)
				return
			}

			buf := make([]byte, len(msg))
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.ReadFull(c, buf); err != nil {
				t.Errorf("client %d read failed: %v", idx, err)
				return
			}
			want := strings.ToUpper(msg)
			if string(buf) != want {
				t.Errorf("client %d response mismatch: got %q want %q", idx, string(buf), want)
			}
		}(i)
	}
	wg.Wait()

	if ticketSeen != "abc123ticket" {
		t.Fatalf("expected ticket header abc123ticket, got %q", ticketSeen)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil exit on cancel, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for tunnel shutdown")
	}
}
