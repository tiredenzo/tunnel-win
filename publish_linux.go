package main

import "golang.org/x/sys/unix"

func renameExclusive(tmp, dest string) error {
	return unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, dest, unix.RENAME_NOREPLACE)
}
