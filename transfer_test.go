package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectBadOffer(t *testing.T) {
	for _, name := range []string{"", "..", "../secret", `..\secret`, "C:file", "a\nb", "\u202eevil", string([]byte{0xff}), strings.Repeat("x", maxNameBytes+1)} {
		data := make([]byte, 10)
		binary.BigEndian.PutUint16(data, uint16(len(name)))
		if err := writeOffer(io.Discard, Offer{Name: name}); err == nil {
			t.Fatalf("encoded invalid name %q", name)
		}
		if _, err := readOffer(bytes.NewReader(append(data, name...))); err == nil {
			t.Fatalf("accepted %q", name)
		}
	}
}

func TestPublishPreservesExisting(t *testing.T) {
	dir := t.TempDir()
	dst, tmp := filepath.Join(dir, "target"), filepath.Join(dir, "partial")
	if err := os.WriteFile(dst, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := renameExclusive(tmp, dst); !errors.Is(err, os.ErrExist) {
		t.Fatalf("publish: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "original" {
		t.Fatal("destination changed", err)
	}
}

func TestPersistentDevice(t *testing.T) {
	dir := t.TempDir()
	a, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadIdentity(dir)
	if err != nil || a.code != b.code || !bytes.Equal(a.signer.PublicKey().Marshal(), b.signer.PublicKey().Marshal()) {
		t.Fatal("identity changed", err)
	}
	if _, err = a.peerTLS(a.code); err == nil {
		t.Fatal("accepted self pairing")
	}
}
