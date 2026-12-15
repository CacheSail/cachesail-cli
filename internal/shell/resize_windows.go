//go:build windows

package shell

import "context"

func startResizeWatcher(_ context.Context, _ int, _ func(cols, rows int)) {
	// Windows console resize notifications require polling or Win32 console events; initial size is passed at attach time.
}
