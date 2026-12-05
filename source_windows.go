package main

import (
	"io/fs"
	"os"
	"syscall"
)

const sourceReadFlags = os.O_RDONLY

// Junctions and cloud placeholders can look like ordinary directories or files.
func isReparsePoint(info fs.FileInfo) bool {
	return info.Sys().(*syscall.Win32FileAttributeData).FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
