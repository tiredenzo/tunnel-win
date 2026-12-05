package main

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Bound the in-memory inventory. File contents are never kept in it.
const maxFolderEntries = 100_000

type folderEntry struct {
	name string // slash-separated, relative to the selected directory
	info fs.FileInfo
}

type source struct {
	Offer
	file    *os.File
	root    *os.Root
	entries []folderEntry
}

func sameSource(want, got fs.FileInfo) bool {
	return !isReparsePoint(got) && os.SameFile(want, got) && want.Mode().Type() == got.Mode().Type()
}

func openChecked(root *os.Root, name string, want fs.FileInfo) (*os.File, error) {
	f, err := root.OpenFile(name, sourceReadFlags, 0)
	if err != nil {
		return nil, err
	}
	got, err := f.Stat()
	if err == nil && !sameSource(want, got) {
		err = fmt.Errorf("source changed: %s", name)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func openSource(selected string) (*source, error) {
	selected = filepath.Clean(selected)
	name := filepath.Base(selected)
	if !validName(name) {
		return nil, errors.New("choose a file or folder with a printable name")
	}
	parent, err := os.OpenRoot(filepath.Dir(selected))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if isReparsePoint(info) || (!info.IsDir() && !info.Mode().IsRegular()) {
		return nil, errors.New("choose a regular file or folder; links and special files cannot be sent")
	}
	s := &source{Offer: Offer{Name: name, Folder: info.IsDir()}}
	if !s.Folder {
		s.Size = info.Size()
		s.file, err = openChecked(parent, name, info)
		return s, err
	}
	s.root, err = parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	got, err := s.root.Stat(".")
	if err == nil && !sameSource(info, got) {
		err = errors.New("selected folder changed")
	}
	if err != nil {
		s.root.Close()
		return nil, err
	}
	return s, nil
}

func (s *source) close() {
	if s.Folder {
		s.root.Close()
	} else {
		s.file.Close()
	}
}

func validComponent(name string) bool {
	return validName(name) && filepath.IsLocal(name) && !strings.ContainsAny(name, `<>"|?*`) &&
		!strings.HasSuffix(name, ".") && !strings.HasSuffix(name, " ")
}

// Inventory before offering, then send these exact entries from the pinned root.
// Read directory names in batches so even an oversized folder fails within bounds.
func (s *source) scan(ctx context.Context, prefix string, dir *os.File) error {
	for {
		names, err := dir.Readdirnames(64)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		for _, base := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := path.Join(prefix, base)
			if !validComponent(base) || len(name) > 4096 {
				return fmt.Errorf("unsupported folder entry name: %q", name)
			}
			if len(s.entries) == maxFolderEntries {
				return fmt.Errorf("folders may contain up to %d entries", maxFolderEntries)
			}
			local := filepath.FromSlash(name)
			info, err := s.root.Lstat(local)
			if err != nil {
				return err
			}
			if isReparsePoint(info) || (!info.IsDir() && !info.Mode().IsRegular()) {
				return fmt.Errorf("cannot send link or special file %q", name)
			}
			s.entries = append(s.entries, folderEntry{name, info})
			if info.IsDir() {
				sub, err := openChecked(s.root, local, info)
				if err != nil {
					return err
				}
				err = s.scan(ctx, name, sub)
				sub.Close()
				if err != nil {
					return err
				}
			} else {
				if info.Size() > math.MaxInt64-s.Size {
					return errors.New("folder size exceeds transfer limit")
				}
				s.Size += info.Size()
			}
		}
	}
}

func (s *source) prepare(ctx context.Context) error {
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := s.scan(ctx, "", dir); err != nil {
		return err
	}
	s.Entries = uint32(len(s.entries))
	return nil
}

func (e *engine) sendFolder(op *operation, w io.Writer, s *source) error {
	tw := tar.NewWriter(w)
	for _, entry := range s.entries {
		if err := op.ctx.Err(); err != nil {
			return err
		}
		local := filepath.FromSlash(entry.name)
		info, err := s.root.Lstat(local)
		if err != nil {
			return err
		}
		if !sameSource(entry.info, info) || entry.info.Size() != info.Size() || !entry.info.ModTime().Equal(info.ModTime()) {
			return fmt.Errorf("source changed: %s", entry.name)
		}
		h := &tar.Header{Name: entry.name, Typeflag: tar.TypeReg, Mode: 0600, Size: info.Size(), Format: tar.FormatPAX}
		if info.IsDir() {
			h.Typeflag, h.Mode, h.Size = tar.TypeDir, 0700, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if !info.IsDir() {
			f, err := openChecked(s.root, local, info)
			if err != nil {
				return err
			}
			err = e.copyBytes(op, tw, f, h.Size)
			if err == nil {
				var after fs.FileInfo
				after, err = f.Stat()
				if err == nil && (after.Size() != h.Size || !after.ModTime().Equal(info.ModTime())) {
					err = fmt.Errorf("source changed while reading: %s", entry.name)
				}
			}
			f.Close()
			if err != nil {
				return err
			}
		}
	}
	// Only commit the stream after every inventoried entry was written.
	if err := tw.Close(); err != nil {
		return err
	}
	_, err := w.Write([]byte{'E'})
	return err
}

func (e *engine) extractFolder(op *operation, r io.Reader, stage string, offer Offer) error {
	root, err := os.OpenRoot(stage)
	if err != nil {
		return err
	}
	defer root.Close()
	tr := tar.NewReader(r)
	// Require explicit, exactly spelled parents. Exclusive creation rejects
	// duplicates and native filesystem aliases (case or Unicode normalization).
	dirs := map[string]bool{".": true}
	var count uint32
	var size int64
	for {
		if err := op.ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if count >= offer.Entries || h.Size < 0 || h.Size > offer.Size-size {
			return errors.New("folder exceeds its offer")
		}
		name := h.Name
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if len(name) > 4096 || name == "." || !fs.ValidPath(name) || !dirs[path.Dir(name)] || h.Linkname != "" {
			return fmt.Errorf("invalid folder entry %q", name)
		}
		for part := range strings.SplitSeq(name, "/") {
			if !validComponent(part) {
				return fmt.Errorf("unsafe folder entry %q", name)
			}
		}
		local := filepath.FromSlash(name)
		switch h.Typeflag {
		case tar.TypeDir:
			if h.Size != 0 {
				return errors.New("invalid directory size")
			}
			if err := root.Mkdir(local, 0700); err != nil {
				return err
			}
			dirs[name] = true
		case tar.TypeReg:
			f, err := root.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			copyErr := e.copyBytes(op, f, tr, h.Size)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		default:
			return fmt.Errorf("unsupported archive entry type for %q", name)
		}
		count++
		size += h.Size
	}
	if count != offer.Entries || size != offer.Size {
		return errors.New("incomplete folder transfer")
	}
	// archive/tar accepts EOF at an entry boundary, including for an empty
	// stream. EOF alone never authorizes publication.
	return expect(r, 'E')
}
