package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

type RelayPrompt struct {
	ID          string
	Endpoint    string
	Fingerprint string
}

// Keep one immutable pin per endpoint. Two app instances can add different
// endpoints, and an exclusive publish prevents competing pins from replacing one another.
func relayPinPath(dir, endpoint string) string {
	return filepath.Join(dir, "trusted-relays", fmt.Sprintf("%x.pub", sha256.Sum256([]byte(endpoint))))
}

func parseRelayKey(data []byte) (ssh.PublicKey, error) {
	key, _, opts, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || len(opts) != 0 || len(rest) != 0 || key.Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("invalid stored Ed25519 relay host key")
	}
	return key, nil
}

func loadRelayPin(dir, endpoint string) (ssh.PublicKey, error) {
	p := relayPinPath(dir, endpoint)
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := parseRelayKey(data)
	if err != nil {
		return nil, fmt.Errorf("cannot verify %s using %s: %w", endpoint, p, err)
	}
	return key, nil
}

func checkRelayPin(dir, endpoint string, expected, actual ssh.PublicKey) error {
	if !bytes.Equal(expected.Marshal(), actual.Marshal()) {
		return fmt.Errorf("relay host key changed for %s. Saved %s, received %s. Verify the change with your administrator. Saved key: %s", endpoint, ssh.FingerprintSHA256(expected), ssh.FingerprintSHA256(actual), relayPinPath(dir, endpoint))
	}
	return nil
}

func rememberRelay(dir, endpoint string, key ssh.PublicKey) error {
	p := relayPinPath(dir, endpoint)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	data := bytes.TrimSpace(ssh.MarshalAuthorizedKey(key))
	data = append(data, []byte(" "+endpoint+"\n")...)
	if err := writePrivateFile(p, data, renameExclusive); !errors.Is(err, os.ErrExist) {
		return err
	}
	// Another instance may have saved a key since the first-use check.
	existing, err := loadRelayPin(dir, endpoint)
	if err != nil {
		return err
	}
	if existing == nil {
		return errors.New("relay pin disappeared while saving")
	}
	return checkRelayPin(dir, endpoint, existing, key)
}

// Returning this from the key-exchange callback ends discovery before SSH
// user authentication. The retry verifies the approved key on a new connection.
type unknownRelay struct{ key ssh.PublicKey }

func (u *unknownRelay) Error() string { return "relay trust confirmation required" }

func discoverRelayKey(_ string, _ net.Addr, key ssh.PublicKey) error {
	if key.Type() != ssh.KeyAlgoED25519 {
		return fmt.Errorf("relay presented %s; a plain Ed25519 host key is required", key.Type())
	}
	return &unknownRelay{key}
}

func (e *engine) connectRelay(s *session, c Config) error {
	addr := c.address()
	pin, err := loadRelayPin(e.dir, addr)
	if err != nil {
		return err
	}
	cfg := &ssh.ClientConfig{User: c.User, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}}
	if pin == nil {
		cfg.HostKeyCallback = discoverRelayKey
		err = e.runRelay(s, c, cfg)
		var unknown *unknownRelay
		if !errors.As(err, &unknown) {
			return err
		}
		pin = unknown.key
		if err := e.awaitRelayTrust(s, addr, pin); err != nil {
			return err
		}
	}
	cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(e.id.signer)}
	cfg.HostKeyCallback = func(_ string, _ net.Addr, actual ssh.PublicKey) error {
		return checkRelayPin(e.dir, addr, pin, actual)
	}
	return e.runRelay(s, c, cfg)
}

func (e *engine) awaitRelayTrust(s *session, endpoint string, key ssh.PublicKey) error {
	e.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		e.mu.Unlock()
		return err
	}
	e.state.Trust = &RelayPrompt{ID: rand.Text(), Endpoint: endpoint, Fingerprint: ssh.FingerprintSHA256(key)}
	e.state.Relay = "Awaiting trust"
	e.mu.Unlock()
	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case <-s.trust:
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	return rememberRelay(e.dir, endpoint, key)
}

func (e *engine) decideRelayTrust(prompt RelayPrompt, accept bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.Trust == nil || *e.state.Trust != prompt || e.s == nil || e.s.ctx.Err() != nil {
		return errors.New("this relay trust prompt is no longer active")
	}
	e.state.Trust = nil
	if !accept {
		e.state.Relay = "Disconnecting"
		e.s.stop()
		return nil
	}
	e.state.Relay = "Connecting"
	close(e.s.trust)
	return nil
}
