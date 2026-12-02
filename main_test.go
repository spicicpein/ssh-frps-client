package main

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestDeriveSignerTestVector(t *testing.T) {
	token := []byte("test-token-123")
	signer, err := deriveSigner(token)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := seedHex(token), "bf6377e63c9022bac9cbf68e299d9910205eff6ca8c2d88236d0fce77fa050d1"; got != want {
		t.Fatalf("seed mismatch:\n got %s\nwant %s", got, want)
	}
	if got, want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKAvdYoTTExCQ/EZuYxTjQN1kgZANYNgU9Ud8n5iEgiP"; got != want {
		t.Fatalf("authorized key mismatch:\n got %s\nwant %s", got, want)
	}
	if got, want := ssh.FingerprintSHA256(signer.PublicKey()), "SHA256:hQ60MMnqWQLdXuAI0ukqnO0kJUcBWW3q4u4yJtGu3dU"; got != want {
		t.Fatalf("fingerprint mismatch:\n got %s\nwant %s", got, want)
	}
	utf8Token := []byte("ПроверочныйТокен-é-42")
	utf8Signer, err := deriveSigner(utf8Token)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := seedHex(utf8Token), "68776ee6db228d414b6280a8663af281718c37491a83b9fb2a355d4faf70f603"; got != want {
		t.Fatalf("UTF-8 seed mismatch:\n got %s\nwant %s", got, want)
	}
	if got, want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(utf8Signer.PublicKey()))), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFwXkzP+7oINklBOTQBwUXa14LMNeFHySnWGnYjWsRqN"; got != want {
		t.Fatalf("UTF-8 authorized key mismatch:\n got %s\nwant %s", got, want)
	}
}

func TestYggAddressValidation(t *testing.T) {
	for _, address := range []string{"200:1234::1", "[200:1234::1]", "2ff:ffff::abcd"} {
		if err := validateYggAddress(address); err != nil {
			t.Errorf("valid Ygg address %q rejected: %v", address, err)
		}
	}
	for _, address := range []string{"", "127.0.0.1", "2001:db8::1", "400::1"} {
		if err := validateYggAddress(address); err == nil {
			t.Errorf("invalid address %q accepted", address)
		}
	}
}

func TestReadLimitedLine(t *testing.T) {
	got, err := readLimitedLine(bufio.NewReader(bytes.NewBufferString("{\"ok\":true}\n")), 32)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{\"ok\":true}" {
		t.Fatalf("unexpected line %q", got)
	}
	_, err = readLimitedLine(bufio.NewReader(bytes.NewBufferString("123456789\n")), 8)
	if err == nil {
		t.Fatal("expected line-limit error")
	}
	_, err = readLimitedLine(bufio.NewReader(bytes.NewBufferString("unfinished")), 32)
	if err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}
