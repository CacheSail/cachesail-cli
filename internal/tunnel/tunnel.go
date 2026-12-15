package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/cachesail/cachesail-cli/internal/protocol"
	"github.com/gorilla/websocket"
)

const (
	keepaliveInterval   = 25 * time.Second
	streamOpenTimeout   = 10 * time.Second
	readChunkBufferSize = 32768
)

// Options configures a multiplexed TCP tunnel over Edge WSS.
type Options struct {
	EdgeWsURL   string
	Ticket      string
	Listener    net.Listener
	OnReady     func(addr string)
	LogStderr   io.Writer
}

type streamState struct {
	conn      net.Conn
	readyCh   chan error
	closeOnce sync.Once
}

func (s *streamState) closeConn() {
	s.closeOnce.Do(func() {
		_ = s.conn.Close()
	})
}

// ListenLocal binds 127.0.0.1:<localPort> (or custom bindHost) cleanly before consuming a tunnel ticket.
func ListenLocal(bindHost string, localPort int) (net.Listener, error) {
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	addr := net.JoinHostPort(bindHost, fmt.Sprintf("%d", localPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot bind local address %s (%w) — try passing --port <another-port>", addr, err)
	}
	return ln, nil
}

// Run dials the Edge Gateway WebSocket with the one-time ticket and serves local TCP connections until ctx ends or fatal error.
func Run(ctx context.Context, opts Options) error {
	if opts.Listener == nil {
		return errors.New("local TCP listener is required")
	}
	logOut := opts.LogStderr
	if logOut == nil {
		logOut = os.Stderr
	}

	dialer := websocket.Dialer{
		HandshakeTimeout: 15 * time.Second,
	}
	headers := http.Header{}
	headers.Set("X-CacheSail-Tunnel-Ticket", opts.Ticket)

	wsConn, resp, err := dialer.DialContext(ctx, opts.EdgeWsURL, headers)
	if err != nil {
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			if len(body) > 0 {
				return fmt.Errorf("connect tunnel edge (%d): %s", resp.StatusCode, string(body))
			}
			return fmt.Errorf("connect tunnel edge (%d): %w", resp.StatusCode, err)
		}
		return fmt.Errorf("connect tunnel edge: %w", err)
	}

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		writeMu      sync.Mutex
		streamsMu    sync.Mutex
		streams      = make(map[uint16]*streamState)
		nextStreamID uint16
		fatalErrMu   sync.Mutex
		fatalErr     error
	)

	setFatalErr := func(err error) {
		if err == nil {
			return
		}
		fatalErrMu.Lock()
		if fatalErr == nil {
			fatalErr = err
		}
		fatalErrMu.Unlock()
	}

	writeFrame := func(f protocol.Frame) error {
		raw, err := protocol.Encode(f)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = wsConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return wsConn.WriteMessage(websocket.BinaryMessage, raw)
	}

	allocateStream := func(conn net.Conn) (uint16, *streamState, error) {
		streamsMu.Lock()
		defer streamsMu.Unlock()
		for i := 0; i < 65535; i++ {
			nextStreamID++
			if nextStreamID == 0 {
				nextStreamID = 1
			}
			if _, exists := streams[nextStreamID]; !exists {
				st := &streamState{
					conn:    conn,
					readyCh: make(chan error, 1),
				}
				streams[nextStreamID] = st
				return nextStreamID, st, nil
			}
		}
		return 0, nil, errors.New("exhausted concurrent tunnel stream IDs")
	}

	removeStream := func(streamID uint16) *streamState {
		streamsMu.Lock()
		st := streams[streamID]
		delete(streams, streamID)
		streamsMu.Unlock()
		return st
	}

	closeAllStreams := func() {
		streamsMu.Lock()
		all := make([]*streamState, 0, len(streams))
		for id, st := range streams {
			all = append(all, st)
			delete(streams, id)
		}
		streamsMu.Unlock()
		for _, st := range all {
			st.closeConn()
		}
	}

	// Shut down listener & WebSocket cleanly when cancelled.
	go func() {
		<-sessionCtx.Done()
		_ = opts.Listener.Close()
		writeMu.Lock()
		_ = wsConn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "client closed"),
			time.Now().Add(2*time.Second),
		)
		writeMu.Unlock()
		_ = wsConn.Close()
		closeAllStreams()
	}()

	// Periodic WebSocket + tunnel keepalive ping (does NOT wake or reset Edge 15m data idle timer).
	go func() {
		ticker := time.NewTicker(keepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessionCtx.Done():
				return
			case <-ticker.C:
				if err := writeFrame(protocol.Frame{Type: protocol.FrameKeepalivePing, StreamID: 0}); err != nil {
					return
				}
			}
		}
	}()

	// Read frames from Edge WebSocket -> local TCP streams.
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer cancel()
		for {
			msgType, payload, err := wsConn.ReadMessage()
			if err != nil {
				if sessionCtx.Err() == nil && !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
					setFatalErr(fmt.Errorf("tunnel connection closed: %w", err))
				}
				return
			}
			if msgType != websocket.BinaryMessage {
				continue
			}
			frames, err := protocol.DecodeAll(payload)
			if err != nil {
				setFatalErr(fmt.Errorf("invalid tunnel frame from server: %w", err))
				return
			}
			for _, f := range frames {
				switch f.Type {
				case protocol.FrameOpenOK:
					streamsMu.Lock()
					st := streams[f.StreamID]
					streamsMu.Unlock()
					if st != nil {
						select {
						case st.readyCh <- nil:
						default:
						}
					}
				case protocol.FrameStreamErr:
					msg := string(f.Payload)
					if msg == "" {
						msg = "upstream container error"
					}
					if f.StreamID == 0 {
						setFatalErr(errors.New(msg))
						return
					}
					st := removeStream(f.StreamID)
					if st != nil {
						select {
						case st.readyCh <- errors.New(msg):
						default:
						}
						st.closeConn()
					}
					_, _ = fmt.Fprintf(logOut, "stream #%d error: %s\n", f.StreamID, msg)
				case protocol.FrameData:
					streamsMu.Lock()
					st := streams[f.StreamID]
					streamsMu.Unlock()
					if st != nil && len(f.Payload) > 0 {
						if _, err := st.conn.Write(f.Payload); err != nil {
							_ = writeFrame(protocol.Frame{Type: protocol.FrameClose, StreamID: f.StreamID})
							if removed := removeStream(f.StreamID); removed != nil {
								removed.closeConn()
							}
						}
					}
				case protocol.FrameClose:
					if st := removeStream(f.StreamID); st != nil {
						select {
						case st.readyCh <- io.EOF:
						default:
						}
						st.closeConn()
					}
				case protocol.FrameKeepalivePing:
					_ = writeFrame(protocol.Frame{Type: protocol.FrameKeepalivePong, StreamID: 0})
				}
			}
		}
	}()

	if opts.OnReady != nil {
		opts.OnReady(opts.Listener.Addr().String())
	}

	// Accept incoming local TCP connections (e.g., pgAdmin / TablePlus / psql) until cancelled.
	var acceptWG sync.WaitGroup
	for {
		localConn, err := opts.Listener.Accept()
		if err != nil {
			if sessionCtx.Err() == nil {
				setFatalErr(fmt.Errorf("local listener accept failed: %w", err))
			}
			break
		}
		if tc, ok := localConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
		}

		streamID, st, err := allocateStream(localConn)
		if err != nil {
			_ = localConn.Close()
			_, _ = fmt.Fprintf(logOut, "rejected local connection: %v\n", err)
			continue
		}

		acceptWG.Add(1)
		go func(sid uint16, state *streamState) {
			defer acceptWG.Done()
			defer func() {
				if removed := removeStream(sid); removed != nil {
					removed.closeConn()
				} else {
					state.closeConn()
				}
			}()

			if err := writeFrame(protocol.Frame{Type: protocol.FrameOpenTCP, StreamID: sid}); err != nil {
				return
			}

			select {
			case err := <-state.readyCh:
				if err != nil {
					return
				}
			case <-time.After(streamOpenTimeout):
				_ = writeFrame(protocol.Frame{Type: protocol.FrameClose, StreamID: sid})
				return
			case <-sessionCtx.Done():
				return
			}

			buf := make([]byte, readChunkBufferSize)
			for {
				n, readErr := state.conn.Read(buf)
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, buf[:n])
					if err := writeFrame(protocol.Frame{Type: protocol.FrameData, StreamID: sid, Payload: chunk}); err != nil {
						return
					}
				}
				if readErr != nil {
					_ = writeFrame(protocol.Frame{Type: protocol.FrameClose, StreamID: sid})
					return
				}
			}
		}(streamID, st)
	}

	cancel()
	<-readerDone
	acceptWG.Wait()

	fatalErrMu.Lock()
	defer fatalErrMu.Unlock()
	if ctx.Err() != nil && fatalErr == nil {
		return nil
	}
	return fatalErr
}
