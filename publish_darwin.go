package main

import "golang.org/x/sys/unix"

// The receiver can only create a new destination, even if another file
// appeared after the save dialog closed.
func renameExclusive(tmp, dest string) error {
	return unix.RenamexNp(tmp, dest, unix.RENAME_EXCL)
}
