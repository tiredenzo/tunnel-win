package main

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestRelayPinsAreEndpointScoped(t *testing.T) {
	dir := t.TempDir()
	first, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	one := Config{Host: "RELAY.example", Port: 22}
	two := Config{Host: "relay.example", Port: 2222}
	pub := first.signer.PublicKey()
	if err := rememberRelay(dir, one.address(), pub); err != nil {
		t.Fatal(err)
	}
	if key, err := loadRelayPin(dir, two.address()); key != nil || err != nil {
		t.Fatal("shared trust across ports", err)
	}
	if key, err := loadRelayPin(dir, "other.example:22"); key != nil || err != nil {
		t.Fatal("shared trust across hosts", err)
	}
	if err := rememberRelay(dir, two.address(), second.signer.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if err := rememberRelay(dir, one.address(), second.signer.PublicKey()); err == nil {
		t.Fatal("overwrote an existing pin")
	}
	for addr, want := range map[string]ssh.PublicKey{"relay.example:22": pub, "relay.example:2222": second.signer.PublicKey()} {
		key, err := loadRelayPin(dir, addr)
		if err != nil || key == nil || !bytes.Equal(key.Marshal(), want.Marshal()) {
			t.Fatalf("wrong pin for %s: %v", addr, err)
		}
	}
	if err := os.WriteFile(relayPinPath(dir, one.address()), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRelayPin(dir, one.address()); err == nil {
		t.Fatal("treated a corrupt pin as first use")
	}
}

func TestDiscoveryRejectsEd25519Certificate(t *testing.T) {
	device, err := loadIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: device.signer.PublicKey(), CertType: ssh.HostCert}
	err = discoverRelayKey("relay.example:22", nil, cert)
	var prompt *unknownRelay
	if err == nil || errors.As(err, &prompt) {
		t.Fatal("discovery accepted a host certificate")
	}
}
