//go:build !windows

package shell

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

func startResizeWatcher(ctx context.Context, fd int, onResize func(cols, rows int)) {
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-ctx.Done():
				return
			case <-sigCh:
				cols, rows, err := term.GetSize(fd)
				if err == nil && cols > 0 && rows > 0 {
					onResize(cols, rows)
				}
			}
		}
	}()
}
