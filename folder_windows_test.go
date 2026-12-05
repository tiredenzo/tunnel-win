package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestFolderRejectsJunction(t *testing.T) {
	parent := t.TempDir()
	selected := filepath.Join(parent, "tree")
	if err := os.Mkdir(selected, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parent, "outside"), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", `tree\junction`, "outside")
	cmd.Dir = parent
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make junction: %v: %s", err, output)
	}
	s, err := openSource(selected)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if err := s.prepare(context.Background()); err == nil {
		t.Fatal("accepted nested junction")
	}
}
