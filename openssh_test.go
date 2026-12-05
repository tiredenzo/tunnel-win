//go:build (darwin || linux) && integration

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, e *engine, predicate func(State) bool) State {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		s := e.snapshot()
		if predicate(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %+v", s)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitPhase(t *testing.T, e *engine, phase string) Transfer {
	t.Helper()
	return waitFor(t, e, func(s State) bool { return s.Transfer.Phase == phase }).Transfer
}

type testRelay struct {
	config  Config
	key     ssh.PublicKey
	logPath string
	stop    func()
}

// Launch a fresh unprivileged OpenSSH daemon with only the two test clients'
// public keys allowed. The pair's relay listener ports must be free.
func startSSHD(t *testing.T, a, b *identity, listenPort int) *testRelay {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	key, err := ssh.MarshalPrivateKey(priv, "")
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "host"), pem.EncodeToMemory(key), 0600))
	hostKey, err := ssh.NewPublicKey(pub)
	must(t, err)
	var keys strings.Builder
	for i, id := range []*identity{a, b} {
		fmt.Fprintf(&keys, `restrict,port-forwarding,permitlisten="127.0.0.1:%d",permitopen="127.0.0.1:%d" %s`, 43121+i, 43122-i, ssh.MarshalAuthorizedKey(id.signer.PublicKey()))
	}
	must(t, os.WriteFile(filepath.Join(dir, "authorized"), []byte(keys.String()), 0600))
	ln, err := net.Listen("tcp4", loopback(listenPort))
	must(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	must(t, ln.Close())
	who, err := user.Current()
	must(t, err)
	cfg := fmt.Sprintf(`ListenAddress 127.0.0.1
Port %d
HostKey "%s/host"
LogLevel DEBUG1
PidFile "%s/pid"
AuthorizedKeysFile "%s/authorized"
StrictModes no
UsePAM no
AllowUsers %s
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
MaxSessions 0
GatewayPorts no
AllowTcpForwarding yes
AllowStreamLocalForwarding no
PermitTTY no
PermitTunnel no
X11Forwarding no
AllowAgentForwarding no
`, port, dir, dir, dir, who.Username)
	conf := filepath.Join(dir, "sshd_config")
	must(t, os.WriteFile(conf, []byte(cfg), 0600))
	logPath := filepath.Join(dir, "sshd.log")
	cmd := exec.Command("/usr/sbin/sshd", "-D", "-E", logPath, "-f", conf)
	must(t, cmd.Start())
	stop := func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			b, _ := os.ReadFile(logPath)
			t.Log(string(b[max(0, len(b)-3500):]))
		}
	})
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond); err == nil {
			c.Close()
			return &testRelay{config: Config{Host: "127.0.0.1", Port: port, User: who.Username}, key: hostKey, logPath: logPath, stop: stop}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("sshd did not start")
	return nil
}

// Common Linux filesystems limit a component to 255 bytes; APFS also lets
// us exercise wire names longer than 255 UTF-8 bytes.
func longComponent(char string) string {
	if runtime.GOOS == "linux" {
		return strings.Repeat(char, 80)
	}
	return strings.Repeat(char, 100)
}

func TestOpenSSH(t *testing.T) {
	newDevice := func() *engine {
		e, err := newEngine(t.TempDir())
		must(t, err)
		return e
	}
	a, b := newDevice(), newDevice()
	relay := startSSHD(t, a.id, b.id, 0)
	cfgA := relay.config
	cfgB := cfgA
	cfgA.PeerCode = b.id.code
	cfgB.PeerCode = a.id.code
	t.Cleanup(func() { a.disconnect(); b.disconnect(); a.workers.Wait(); b.workers.Wait() })
	connect := func(e *engine, c Config) {
		t.Helper()
		must(t, e.connect(c))
		s := waitFor(t, e, func(s State) bool { return s.Relay == "Offline" || s.Relay == "Connected" || s.Trust != nil })
		if s.Relay != "Connected" {
			t.Fatal(s.Message)
		}
	}
	disconnect := func(e *engine) {
		e.disconnect()
		e.workers.Wait()
	}
	prompt := func(e *engine, c Config) RelayPrompt {
		t.Helper()
		must(t, e.connect(c))
		st := waitFor(t, e, func(st State) bool { return st.Trust != nil || st.Relay == "Offline" })
		if st.Trust == nil || st.Trust.Endpoint != c.address() || st.Trust.Fingerprint != ssh.FingerprintSHA256(relay.key) {
			t.Fatalf("incorrect trust prompt: %+v", st)
		}
		return *st.Trust
	}
	authSeen := func(r *testRelay) bool {
		data, err := os.ReadFile(r.logPath)
		must(t, err)
		return bytes.Contains(data, []byte("userauth-request for user"))
	}
	first := prompt(a, cfgA)
	for _, changed := range []RelayPrompt{
		{ID: first.ID, Endpoint: "other.example:22", Fingerprint: first.Fingerprint},
		{ID: first.ID, Endpoint: first.Endpoint, Fingerprint: "SHA256:wrong"},
	} {
		if a.decideRelayTrust(changed, true) == nil {
			t.Fatal("accepted mismatched consent")
		}
	}
	must(t, a.decideRelayTrust(first, false))
	waitFor(t, a, func(s State) bool { return s.Relay == "Offline" })
	stale := prompt(a, cfgA)
	if a.decideRelayTrust(first, true) == nil {
		t.Fatal("previous prompt accepted")
	}
	disconnect(a)
	if a.decideRelayTrust(stale, true) == nil {
		t.Fatal("accepted prompt after disconnect")
	}
	pin, err := loadRelayPin(a.dir, cfgA.address())
	must(t, err)
	if pin != nil || authSeen(relay) {
		t.Fatal("untrusted attempt saved a key or offered authentication")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "relay.json")); !os.IsNotExist(err) {
		t.Fatal("canceled attempt saved new configuration")
	}
	// Restart the second-port device with an old config. Even a stale Role
	// must be ignored when both listener ports are still free.
	legacy, err := json.Marshal(struct {
		Config
		Role     string
		RelayKey string
	}{cfgB, "A", string(ssh.MarshalAuthorizedKey(relay.key))})
	must(t, err)
	cfgPath := filepath.Join(b.dir, "relay.json")
	must(t, os.WriteFile(cfgPath, legacy, 0600))
	b, err = newEngine(b.dir)
	must(t, err)
	connect(b, b.cfg) // A legacy verified pin must never require first-use consent.
	approved := prompt(a, cfgA)
	must(t, a.decideRelayTrust(approved, true))
	state := waitFor(t, a, func(s State) bool { return s.Relay == "Offline" || s.Relay == "Connected" })
	if state.Relay != "Connected" || !authSeen(relay) {
		t.Fatalf("approved connection failed: %+v", state)
	}
	pin, err = loadRelayPin(a.dir, cfgA.address())
	must(t, err)
	if pin == nil || !bytes.Equal(pin.Marshal(), relay.key.Marshal()) {
		t.Fatal("approved pin not saved")
	}
	disconnect(a)
	a, err = newEngine(a.dir)
	must(t, err)
	connect(a, a.cfg) // restart, same endpoint, no prompt

	if b.s.peerPort != 43121 || a.s.peerPort != 43122 {
		t.Fatalf("incorrect peer ports: first device %d, second device %d", a.s.peerPort, b.s.peerPort)
	}
	saved, err := os.ReadFile(cfgPath)
	must(t, err)
	if bytes.Contains(saved, []byte(`"Role"`)) || bytes.Contains(saved, []byte(`"RelayKey"`)) {
		t.Fatal("obsolete fields saved in new configuration")
	}
	if s, err := a.s.client.NewSession(); err == nil {
		s.Close()
		t.Fatal("relay allowed a session")
	}
	if l, err := a.s.client.Listen("tcp4", loopback(43123)); err == nil {
		l.Close()
		t.Fatal("relay allowed an extra listener")
	}
	if c, err := a.s.client.Dial("tcp", loopback(43121)); err == nil {
		c.Close()
		t.Fatal("relay allowed an unauthorized destination")
	}

	dir := t.TempDir()
	offer := func(from, to *engine, src string) Transfer {
		t.Helper()
		must(t, from.send(src))
		return waitPhase(t, to, "Offer")
	}
	for i, pair := range [][2]*engine{{a, b}, {b, a}, {a, b}} {
		payload := make([]byte, []int{2*1024*1024 + 31, 3*1024*1024 + 17, 0}[i])
		_, err := rand.Read(payload)
		must(t, err)
		name := []string{longComponent("界") + ".txt", "sample — ☀.bin", "empty.bin"}[i]
		src := filepath.Join(dir, name)
		dest := filepath.Join(dir, fmt.Sprintf("received-%d.bin", i))
		must(t, os.WriteFile(src, payload, 0600))
		sender, receiver := pair[0], pair[1]
		o := offer(sender, receiver, src)
		if o.Size != int64(len(payload)) || o.Name != filepath.Base(src) {
			t.Fatal("offer mismatch")
		}
		must(t, receiver.decide(o.ID, dest))
		waitPhase(t, sender, "Complete")
		waitPhase(t, receiver, "Complete")
		actual, err := os.ReadFile(dest)
		must(t, err)
		if !bytes.Equal(actual, payload) {
			t.Fatal("payload mismatch")
		}
		t.Logf("Sent to peer port %d: %d bytes identical", sender.s.peerPort, len(actual))
	}

	t.Run("folders", func(t *testing.T) { testFolders(t, a, b) })

	src := filepath.Join(dir, "received-0.bin")
	o := offer(a, b, src)
	must(t, b.decide(o.ID, ""))
	waitPhase(t, a, "Declined")
	waitPhase(t, b, "Declined")
	offer(b, a, src)
	b.cancel(b.snapshot().Transfer.ID)
	waitPhase(t, b, "Canceled")
	waitPhase(t, a, "Failed")

	// Exercise a real receiver cancel halfway through a declared transfer.
	raw, err := a.s.client.DialContext(context.Background(), "tcp", loopback(a.s.peerPort))
	must(t, err)
	defer raw.Close()
	peer := tls.Client(raw, a.s.tls)
	must(t, peer.Handshake())
	must(t, writeOffer(peer, Offer{Name: "partial.bin", Size: 1000000}))
	o = waitPhase(t, b, "Offer")
	dest := filepath.Join(dir, "partial.bin")
	must(t, b.decide(o.ID, dest))
	must(t, expect(peer, 'A'))
	_, err = peer.Write(append([]byte{'S'}, make([]byte, 65536)...))
	must(t, err)
	waitFor(t, b, func(s State) bool { return s.Transfer.Done == 65536 })
	b.cancel(o.ID)
	waitPhase(t, b, "Canceled")
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("published canceled file")
	}
	tmp, err := filepath.Glob(filepath.Join(dir, "*.part"))
	must(t, err)
	if len(tmp) != 0 {
		t.Fatal("left a partial file")
	}
	if _, err := io.Copy(io.Discard, peer); err == nil {
		t.Log("peer observed EOF")
	}

	// Reject an impostor in each TLS role before exposing an offer.
	other := newDevice()
	disconnect(a)
	bad := cfgA
	bad.PeerCode = other.id.code
	connect(a, bad)
	oldID := b.snapshot().Transfer.ID
	must(t, a.send(src))
	if s := waitPhase(t, a, "Failed"); !strings.Contains(s.Detail, "paired device key mismatch") {
		t.Fatal(s.Detail)
	}
	if b.snapshot().Transfer.ID != oldID {
		t.Fatal("presented unauthenticated offer")
	}
	disconnect(a)
	connect(a, cfgA)
	disconnect(b)
	bad = cfgB
	bad.PeerCode = other.id.code
	connect(b, bad)
	must(t, a.send(src))
	waitPhase(t, a, "Failed")
	if b.snapshot().Transfer.ID != oldID {
		t.Fatal("presented unauthenticated offer")
	}
	// Rotate on exactly the same address, including between discovery and
	// approval for another device. Neither path may send a userauth request.
	disconnect(a)
	disconnect(b)
	fresh := newDevice()
	t.Cleanup(func() { fresh.disconnect(); fresh.workers.Wait() })
	prior := prompt(fresh, cfgA)
	relay.stop()
	rotated := startSSHD(t, a.id, b.id, cfgA.Port)
	must(t, fresh.decideRelayTrust(prior, true))
	must(t, a.connect(cfgA))
	for _, device := range []*engine{a, fresh} {
		st := waitFor(t, device, func(s State) bool { return s.Relay == "Offline" || s.Trust != nil })
		if st.Trust != nil || !strings.Contains(st.Message, "relay host key changed") || !strings.Contains(st.Message, ssh.FingerprintSHA256(rotated.key)) {
			t.Fatalf("rotation not blocked: %+v", st)
		}
		stored, err := loadRelayPin(device.dir, cfgA.address())
		must(t, err)
		if stored == nil || !bytes.Equal(stored.Marshal(), relay.key.Marshal()) {
			t.Fatal("saved pin changed")
		}
	}
	if authSeen(rotated) {
		t.Fatal("offered authentication to relay with changed key")
	}

}

func testFolders(t *testing.T, a, b *engine) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, longComponent("項"))
	must(t, os.MkdirAll(filepath.Join(sourcePath, "docs", "empty"), 0700))
	longName := "docs/" + longComponent("界") + ".txt"
	contents := map[string][]byte{"data.bin": make([]byte, 200000), longName: []byte("hello\n"), "docs/zero": {}}
	_, err := rand.Read(contents["data.bin"])
	must(t, err)
	for name, data := range contents {
		must(t, os.WriteFile(filepath.Join(sourcePath, name), data, 0600))
	}
	for i, pair := range [][2]*engine{{a, b}, {b, a}} {
		sender, receiver := pair[0], pair[1]
		must(t, sender.send(sourcePath))
		offer := waitPhase(t, receiver, "Offer")
		if !offer.Folder || offer.Size != 200006 || offer.Entries != 5 {
			t.Fatalf("bad folder offer: %+v", offer)
		}
		dest := filepath.Join(dir, fmt.Sprintf("received-folder-%d", i))
		must(t, receiver.decide(offer.ID, dest))
		waitPhase(t, sender, "Complete")
		waitPhase(t, receiver, "Complete")
		entries := 0
		must(t, fs.WalkDir(os.DirFS(dest), ".", func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if name == "." {
				return nil
			}
			entries++
			if d.IsDir() {
				if name != "docs" && name != "docs/empty" {
					t.Fatalf("unexpected directory %q", name)
				}
			} else {
				expected, ok := contents[name]
				data, err := os.ReadFile(filepath.Join(dest, name))
				if err != nil {
					return err
				}
				if !ok || !bytes.Equal(data, expected) {
					t.Fatalf("unexpected file %q", name)
				}
			}
			return nil
		}))
		if entries != 5 {
			t.Fatalf("incomplete tree: %d entries", entries)
		}
		t.Logf("Sent to peer port %d: 5 entries and 200006 file bytes identical", sender.s.peerPort)
		sourcePath = dest
	}
	empty := filepath.Join(dir, "empty")
	must(t, os.Mkdir(empty, 0700))
	must(t, a.send(empty))
	o := waitPhase(t, b, "Offer")
	dest := filepath.Join(dir, "got-empty")
	must(t, b.decide(o.ID, dest))
	waitPhase(t, a, "Complete")
	waitPhase(t, b, "Complete")
	items, err := os.ReadDir(dest)
	must(t, err)
	if len(items) != 0 {
		t.Fatal("expected an empty root")
	}

	// Interrupt immediately after the last file. Both advertised totals match,
	// so neither the byte count nor tar.Reader's EOF can authorize publishing.
	for _, mode := range []string{"entry boundary", "missing commit", "cancel", "destination appeared"} {
		t.Run(mode, func(t *testing.T) {
			raw, err := a.s.client.Dial("tcp", loopback(a.s.peerPort))
			must(t, err)
			defer raw.Close()
			conn := tls.Client(raw, a.s.tls)
			must(t, conn.Handshake())
			size := int64(65536)
			must(t, writeOffer(conn, Offer{Name: "project", Size: size, Entries: 1, Folder: true}))
			o := waitPhase(t, b, "Offer")
			parent := t.TempDir()
			dest := filepath.Join(parent, "result")
			must(t, b.decide(o.ID, dest))
			must(t, expect(conn, 'A'))
			_, err = conn.Write([]byte{'S'})
			must(t, err)
			tw := tar.NewWriter(conn)
			must(t, tw.WriteHeader(&tar.Header{Name: "item", Size: size, Typeflag: tar.TypeReg}))
			_, err = tw.Write(make([]byte, size))
			must(t, err)
			waitFor(t, b, func(s State) bool { return s.Transfer.Done == size })
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatal("published before commit")
			}
			switch mode {
			case "entry boundary":
				raw.Close()
			case "missing commit":
				must(t, tw.Close())
				raw.Close()
			case "cancel":
				b.cancel(o.ID)
			case "destination appeared":
				must(t, os.Mkdir(dest, 0700))
				must(t, os.WriteFile(filepath.Join(dest, "original"), []byte("keep"), 0600))
				must(t, tw.Close())
				_, err = conn.Write([]byte{'E'})
				must(t, err)
			}
			if mode == "cancel" {
				waitPhase(t, b, "Canceled")
			} else {
				waitPhase(t, b, "Failed")
			}
			items, err := os.ReadDir(parent)
			must(t, err)
			if mode == "destination appeared" {
				kept, err := os.ReadFile(filepath.Join(dest, "original"))
				must(t, err)
				if len(items) != 1 || string(kept) != "keep" {
					t.Fatal("destination replaced or stage retained")
				}
			} else if len(items) != 0 {
				t.Fatalf("incomplete transfer left %v", items)
			}
		})
	}
}
