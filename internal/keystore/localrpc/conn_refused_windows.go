//go:build windows

package localrpc

import (
	"errors"
	"syscall"
)

// wsaeconnrefused is WSAECONNREFUSED, which the Windows socket layer
// answers for a connection the address refused. syscall.ECONNREFUSED is a
// different, invented number on Windows and never matches it.
const wsaeconnrefused = syscall.Errno(10061)

// isConnectionRefused reports whether err is a connection the address
// refused: nothing listens there.
func isConnectionRefused(err error) bool {
	return errors.Is(err, wsaeconnrefused) || errors.Is(err, syscall.ECONNREFUSED)
}
