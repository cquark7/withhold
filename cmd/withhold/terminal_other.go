//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !zos && !windows

package main

import "errors"

// openControllingTTY reports that no interactive terminal is available on
// platforms without a controlling-TTY implementation.
func openControllingTTY() (*ttyIO, error) {
	return nil, errors.New("no interactive terminal")
}
