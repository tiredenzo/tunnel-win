package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

type Config struct {
	Host     string
	Port     int
	User     string
	PeerCode string
}

type identity struct {
	signer ssh.Signer
	cert   tls.Certificate
	code   string
}

// Write and close a private sibling file before installing it with the
// caller's rename operation. CreateTemp sets owner-only permissions.
func writePrivateFile(path string, data []byte, rename func(string, string) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tunnel-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

func loadIdentity(dir string) (*identity, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "device.keys")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		seeds := make([]byte, 2*ed25519.SeedSize)
		if _, err := rand.Read(seeds); err != nil {
			return nil, err
		}
		if err := writePrivateFile(path, seeds, renameExclusive); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(data) != 2*ed25519.SeedSize {
		return nil, errors.New("invalid device.keys file")
	}
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(data[:ed25519.SeedSize]))
	if err != nil {
		return nil, err
	}
	key := ed25519.NewKeyFromSeed(data[ed25519.SeedSize:])
	pub := key.Public().(ed25519.PublicKey)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return nil, err
	}
	return &identity{signer, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, "tw1-" + base64.RawURLEncoding.EncodeToString(pub)}, nil
}

func (id *identity) peerTLS(code string) (*tls.Config, error) {
	prefix, encoded, ok := strings.Cut(code, "-")
	key, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if !ok || prefix != "tw1" || err != nil || len(key) != ed25519.PublicKeySize || code == id.code {
		return nil, errors.New("enter the other device’s pairing code")
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{id.cert},
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		// Pairing pins the Ed25519 identity directly. TLS CertificateVerify
		// proves possession of its private key on both sides.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 1 {
				if pub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey); ok && pub.Equal(ed25519.PublicKey(key)) {
					return nil
				}
			}
			return errors.New("paired device key mismatch")
		},
	}, nil
}

func (c Config) address() string {
	host := strings.ToLower(c.Host)
	if ip, err := netip.ParseAddr(c.Host); err == nil {
		host = ip.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(c.Port))
}

func (c Config) validate() error {
	if c.Host == "" || strings.ContainsAny(c.Host, " /\\") || strings.IndexFunc(c.Host, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) >= 0 || c.Port < 1 || c.Port > 65535 || c.User == "" {
		return errors.New("check the relay host, port and username")
	}
	return nil
}

func readConfig(dir string) (Config, error) {
	// RelayKey was supplied locally in earlier releases. Import it before
	// allowing connection settings to be edited or saved for another endpoint.
	saved := struct {
		Config
		RelayKey string
	}{Config: Config{Port: 22, User: "tunnelpair"}}
	data, err := os.ReadFile(filepath.Join(dir, "relay.json"))
	if errors.Is(err, os.ErrNotExist) {
		return saved.Config, nil
	}
	if err != nil {
		return Config{}, err
	}
	if err = json.Unmarshal(data, &saved); err != nil {
		return Config{}, err
	}
	if saved.RelayKey != "" {
		if err := saved.Config.validate(); err != nil {
			return Config{}, fmt.Errorf("import saved relay key: %w", err)
		}
		key, err := parseRelayKey([]byte(saved.RelayKey))
		if err != nil {
			return Config{}, fmt.Errorf("import saved relay key: %w", err)
		}
		if err := rememberRelay(dir, saved.address(), key); err != nil {
			return Config{}, err
		}
		if err := saveConfig(dir, saved.Config); err != nil {
			return Config{}, err
		}
	}
	return saved.Config, nil
}

func saveConfig(dir string, c Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(dir, "relay.json"), b, os.Rename); err != nil {
		return fmt.Errorf("save relay settings: %w", err)
	}
	return nil
}
