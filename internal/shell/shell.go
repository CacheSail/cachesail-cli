package shell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/cachesail/cachesail-cli/internal/protocol"
	"github.com/gorilla/websocket"
	"golang.org/x/term"
)

const shellKeepaliveInterval = 25 * time.Second

// InitialSize returns current terminal dimensions, falling back to 120x36 when non-TTY.
func InitialSize() (cols, rows int) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return 120, 36
	}
	w, h, err := term.GetSize(fd)
	if err != nil || w < 20 || h < 5 {
		return 120, 36
	}
	return w, h
}

// Options configures an interactive container PTY shell over Edge WSS.
type Options struct {
	EdgeWsURL string
	Ticket    string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
}

// Run attaches an interactive container PTY session and returns the remote exit code.
func Run(ctx context.Context, opts Options) (int, error) {
	in := opts.Stdin
	if in == nil {
		in = os.Stdin
	}
	out := opts.Stdout
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.Stderr
	if errOut == nil {
		errOut = os.Stderr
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
				return 1, fmt.Errorf("connect shell edge (%d): %s", resp.StatusCode, string(body))
			}
			return 1, fmt.Errorf("connect shell edge (%d): %w", resp.StatusCode, err)
		}
		return 1, fmt.Errorf("connect shell edge: %w", err)
	}

	stdinFD := int(os.Stdin.Fd())
	if in == os.Stdin && term.IsTerminal(stdinFD) {
		oldState, err := term.MakeRaw(stdinFD)
		if err == nil {
			defer func() {
				_ = term.Restore(stdinFD, oldState)
			}()
		}
	}

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var writeMu sync.Mutex
	writeRaw := func(raw []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = wsConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return wsConn.WriteMessage(websocket.BinaryMessage, raw)
	}
	writeFrame := func(f protocol.Frame) error {
		raw, err := protocol.Encode(f)
		if err != nil {
			return err
		}
		return writeRaw(raw)
	}

	if in == os.Stdin && term.IsTerminal(stdinFD) {
		cols, rows := InitialSize()
		if resizeBytes, err := protocol.EncodePTYResize(cols, rows); err == nil {
			_ = writeRaw(resizeBytes)
		}
		startResizeWatcher(sessionCtx, stdinFD, func(newCols, newRows int) {
			if resizeBytes, err := protocol.EncodePTYResize(newCols, newRows); err == nil {
				_ = writeRaw(resizeBytes)
			}
		})
	}

	// Keepalive ping loop.
	go func() {
		ticker := time.NewTicker(shellKeepaliveInterval)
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

	// Tear down WebSocket on context cancellation.
	go func() {
		<-sessionCtx.Done()
		writeMu.Lock()
		_ = wsConn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "shell ended"),
			time.Now().Add(2*time.Second),
		)
		writeMu.Unlock()
		_ = wsConn.Close()
	}()

	// Pump stdin -> container PTY.
	go func() {
		buf := make([]byte, 8192)
		for {
			n, readErr := in.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if err := writeFrame(protocol.Frame{Type: protocol.FrameData, StreamID: 1, Payload: chunk}); err != nil {
					return
				}
			}
			if readErr != nil {
				return
			}
		}
	}()

	exitCode := 0
	var shellErr error

	for {
		msgType, payload, err := wsConn.ReadMessage()
		if err != nil {
			if sessionCtx.Err() == nil && !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				if shellErr == nil {
					shellErr = fmt.Errorf("shell connection closed: %w", err)
				}
			}
			break
		}
		if msgType != websocket.BinaryMessage {
			continue
		}
		frames, err := protocol.DecodeAll(payload)
		if err != nil {
			shellErr = fmt.Errorf("invalid tunnel frame: %w", err)
			break
		}
		done := false
		for _, f := range frames {
			switch f.Type {
			case protocol.FrameData:
				if len(f.Payload) > 0 {
					_, _ = out.Write(f.Payload)
				}
			case protocol.FrameShellExit:
				if code, err := protocol.DecodeShellExit(f.Payload); err == nil {
					exitCode = code
				}
				done = true
			case protocol.FrameStreamErr:
				msg := string(f.Payload)
				if msg != "" {
					shellErr = errors.New(msg)
					_, _ = fmt.Fprintln(errOut, msg)
				}
				exitCode = 1
				done = true
			case protocol.FrameClose:
				done = true
			case protocol.FrameKeepalivePing:
				_ = writeFrame(protocol.Frame{Type: protocol.FrameKeepalivePong, StreamID: 0})
			}
		}
		if done {
			cancel()
			break
		}
	}

	if shellErr != nil && exitCode == 0 {
		exitCode = 1
	}
	return exitCode, shellErr
}
