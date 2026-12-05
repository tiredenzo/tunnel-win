package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	wr "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/ssh"
)

//go:embed ui
var web embed.FS

type App struct {
	ctx     context.Context
	e       *engine
	initErr error
}

type Setup struct {
	Config   Config
	PairCode string
	SSHKey   string
}

func (a *App) Setup() (Setup, error) {
	if a.initErr != nil {
		return Setup{}, a.initErr
	}
	a.e.mu.Lock()
	defer a.e.mu.Unlock()
	return Setup{a.e.cfg, a.e.id.code, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(a.e.id.signer.PublicKey())))}, nil
}

func (a *App) State() State           { return a.e.snapshot() }
func (a *App) Connect(c Config) error { return a.e.connect(c) }
func (a *App) DecideRelayTrust(p RelayPrompt, accept bool) error {
	return a.e.decideRelayTrust(p, accept)
}
func (a *App) Disconnect() { a.e.disconnect() }
func (a *App) ChooseFile() error {
	p, err := wr.OpenFileDialog(a.ctx, wr.OpenDialogOptions{Title: "Choose a file to send"})
	if err != nil || p == "" {
		return err
	}
	return a.e.send(p)
}
func (a *App) ChooseFolder() error {
	p, err := wr.OpenDirectoryDialog(a.ctx, wr.OpenDialogOptions{Title: "Choose a folder to send"})
	if err != nil || p == "" {
		return err
	}
	return a.e.send(p)
}
func (a *App) SendDropped(path string) error { return a.e.send(path) }
func (a *App) Cancel(id int)                 { a.e.cancel(id) }
func (a *App) Decline(id int) error          { return a.e.decide(id, "") }
func (a *App) Accept(id int) error {
	t := a.e.snapshot().Transfer
	if t.ID != id || t.Phase != "Offer" {
		return errors.New("this offer is no longer available")
	}
	name := t.Name
	if !validComponent(name) {
		if t.Folder {
			name = "received-folder"
		} else {
			name = "received-file"
		}
	}
	if t.Folder {
		parent, err := wr.OpenDirectoryDialog(a.ctx, wr.OpenDialogOptions{Title: "Choose where to create “" + name + "”", CanCreateDirectories: true})
		if err != nil || parent == "" {
			return err
		}
		return a.e.decide(id, filepath.Join(parent, name))
	}
	p, err := wr.SaveFileDialog(a.ctx, wr.SaveDialogOptions{Title: "Save received file under a new name", DefaultFilename: name, CanCreateDirectories: true})
	if err != nil || p == "" {
		return err
	}
	return a.e.decide(id, p)
}

func configDir() (string, error) {
	if runtime.GOOS == "windows" {
		dir := os.Getenv("LOCALAPPDATA")
		if !filepath.IsAbs(dir) {
			return "", errors.New("LOCALAPPDATA must be an absolute path")
		}
		return filepath.Join(dir, "TunnelPair"), nil
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "TunnelPair"), err
}

func main() {
	dir, err := configDir()
	app := &App{initErr: err}
	if err == nil {
		app.e, app.initErr = newEngine(dir)
	}
	assets, err := fs.Sub(web, "ui")
	if err != nil {
		panic(err)
	}
	err = wails.Run(&options.App{
		Title: "TunnelPair", Width: 740, Height: 790, MinWidth: 530, MinHeight: 510,
		AssetServer: &assetserver.Options{Assets: assets},
		DragAndDrop: &options.DragAndDrop{EnableFileDrop: true, DisableWebViewDrop: runtime.GOOS == "darwin"},
		OnStartup:   func(ctx context.Context) { app.ctx = ctx },
		OnShutdown: func(context.Context) {
			if app.e != nil {
				app.e.disconnect()
				app.e.workers.Wait()
			}
		},
		Bind: []any{app},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
