//go:build darwin || linux

package main

import (
	"io/fs"

	"golang.org/x/sys/unix"
)

// A source swapped for a FIFO or symlink must not block or redirect the open.
const sourceReadFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK

func isReparsePoint(fs.FileInfo) bool { return false }
