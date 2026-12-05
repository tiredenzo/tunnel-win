package main

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRejectFolderArchive(t *testing.T) {
	reg := func(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeReg} }
	dir := func(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeDir} }
	tests := map[string][]tar.Header{
		"traversal":                {reg("../escaped")},
		"absolute":                 {reg("/escaped")},
		"separator":                {reg(`..\escaped`)},
		"alternate stream":         {reg("file:stream")},
		"symlink":                  {{Name: "alias", Typeflag: tar.TypeSymlink, Linkname: "../outside"}},
		"hard link":                {{Name: "alias", Typeflag: tar.TypeLink, Linkname: "../outside"}},
		"duplicate file":           {reg("item"), reg("item")},
		"duplicate directory":      {dir("items"), dir("items")},
		"parent spelling":          {dir("Items"), reg("items/file")},
		"file directory collision": {dir("items"), reg("items")},
	}
	for name, headers := range tests {
		t.Run(name, func(t *testing.T) {
			var data bytes.Buffer
			tw := tar.NewWriter(&data)
			for i := range headers {
				if err := tw.WriteHeader(&headers[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			data.WriteByte('E')
			stage := filepath.Join(t.TempDir(), "stage")
			if err := os.Mkdir(stage, 0700); err != nil {
				t.Fatal(err)
			}
			e := &engine{}
			if err := e.extractFolder(&operation{ctx: context.Background()}, &data, stage, Offer{Folder: true, Entries: uint32(len(headers))}); err == nil {
				t.Fatal("unsafe archive accepted")
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(stage), "escaped")); !os.IsNotExist(err) {
				t.Fatal("escaped staging directory", err)
			}
		})
	}
}

func TestFolderDoesNotFollowLinks(t *testing.T) {
	selected := t.TempDir()
	target := t.TempDir()
	link := filepath.Join(selected, "alias")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create test symlink: %v", err)
		}
		t.Fatal(err)
	}
	if s, err := openSource(link); err == nil {
		s.close()
		t.Fatal("accepted linked folder")
	}
	s, err := openSource(selected)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if err := s.prepare(context.Background()); err == nil {
		t.Fatal("accepted nested link")
	}
}

func TestFolderReplacedAfterOffer(t *testing.T) {
	selected := t.TempDir()
	name := filepath.Join(selected, "selected.txt")
	if err := os.WriteFile(name, []byte("selected"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := openSource(selected)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if err := s.prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	secret := []byte("outside the selection")
	if err := os.WriteFile(outside, secret, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, name); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create test symlink: %v", err)
		}
		t.Fatal(err)
	}
	var sent bytes.Buffer
	e := &engine{}
	if err := e.sendFolder(&operation{ctx: context.Background()}, &sent, s); err == nil || bytes.Contains(sent.Bytes(), secret) {
		t.Fatal("source replacement was followed")
	}
}
