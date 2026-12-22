//go:build !windows

package localrpc

import (
	"errors"
	"syscall"
)

// isConnectionRefused reports whether err is a connection the address
// refused: nothing listens there.
func isConnectionRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
