// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Package secrets encrypts values the server stores but must read back, such
// as alert channel tokens, so database dumps and backups don't carry them.
//
// AES-256-GCM with a 32-byte key kept outside the database. A sealed value
// is stored as the JSON object {"sealed": "v1:<key id>:<base64 nonce+ciphertext>"};
// the key id names the key it needs, so a wrong key is reported as such.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	EnvKey      = "COPAN_SECRET_KEY"      // the key itself, base64
	EnvKeyFile  = "COPAN_SECRET_KEY_FILE" // a file holding it
	DefaultFile = "/var/lib/copan-server/secret.key"

	// Purposes, bound into each ciphertext: a value sealed for one field
	// does not open as another.
	ChannelConfig = "alert_channels.config"

	version = "v1"
)

// Box seals and opens secrets with one key.
type Box struct {
	aead cipher.AEAD
	id   string
}

// New makes a Box from a 32-byte key.
func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secret key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(key)
	return &Box{aead: aead, id: hex.EncodeToString(sum[:4])}, nil
}

// ID identifies the key without revealing it.
func (b *Box) ID() string { return b.id }

type sealed struct {
	Sealed string `json:"sealed"`
}

// Seal encrypts plain for purpose.
func (b *Box) Seal(purpose string, plain []byte) (json.RawMessage, error) {
	if b == nil {
		return nil, errors.New("secrets: no secret key is loaded")
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := b.aead.Seal(nonce, nonce, plain, []byte(purpose))
	return json.Marshal(sealed{version + ":" + b.id + ":" + base64.StdEncoding.EncodeToString(ct)})
}

// IsSealed reports whether stored is a sealed value rather than plaintext.
func IsSealed(stored json.RawMessage) bool {
	var s sealed
	return json.Unmarshal(stored, &s) == nil && strings.HasPrefix(s.Sealed, version+":")
}

// Open decrypts a value sealed for purpose. A value stored before
// encryption existed (plaintext) is returned as it is; the server seals
// those at startup.
func (b *Box) Open(purpose string, stored json.RawMessage) ([]byte, error) {
	if !IsSealed(stored) {
		return stored, nil
	}
	var s sealed
	json.Unmarshal(stored, &s)
	parts := strings.SplitN(s.Sealed, ":", 3)
	if len(parts) != 3 {
		return nil, errors.New("secrets: malformed sealed value")
	}
	if b == nil {
		return nil, errors.New("secrets: value is encrypted but no secret key is loaded")
	}
	if parts[1] != b.id {
		return nil, fmt.Errorf("secrets: sealed with key %s, but this server has key %s: set %s to the key file it was written with", parts[1], b.id, EnvKeyFile)
	}
	ct, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(ct) < b.aead.NonceSize() {
		return nil, errors.New("secrets: malformed sealed value")
	}
	n := b.aead.NonceSize()
	plain, err := b.aead.Open(nil, ct[:n], ct[n:], []byte(purpose))
	if err != nil {
		return nil, errors.New("secrets: sealed value does not decrypt: altered, or sealed for another field")
	}
	return plain, nil
}

// Load finds the key: EnvKey, else the file in EnvKeyFile, else
// defaultFile. With create, a missing defaultFile is created with a new
// random key (created reports it). The server creates it; CLI commands
// don't, since one run with sudo would leave a key file the server's user
// can't read. An explicit path that doesn't exist is always an error: a
// typo there would otherwise start a new key and leave every stored
// secret unreadable.
func Load(getenv func(string) string, defaultFile string, create bool) (b *Box, path string, created bool, err error) {
	if v := strings.TrimSpace(getenv(EnvKey)); v != "" {
		b, err = fromText(v, EnvKey)
		return b, "", false, err
	}
	path, explicit := getenv(EnvKeyFile), true
	if path == "" {
		path, explicit = defaultFile, false
	}
	text, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && !explicit {
		if !create {
			return nil, path, false, fmt.Errorf("no secret key at %s yet: start copan-server serve once to create it, or set %s", path, EnvKeyFile)
		}
		text, err = generate(path)
		created = err == nil
	}
	if err != nil {
		return nil, path, false, fmt.Errorf("secret key: %w (set %s or %s)", err, EnvKey, EnvKeyFile)
	}
	b, err = fromText(string(text), path)
	return b, path, created, err
}

func fromText(text, from string) (*Box, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, fmt.Errorf("secret key in %s: not base64: %w", from, err)
	}
	b, err := New(key)
	if err != nil {
		return nil, fmt.Errorf("secret key in %s: %w", from, err)
	}
	return b, nil
}

// generate writes a new key to path, readable only by its owner. O_EXCL:
// two servers starting at once can't each write their own.
func generate(path string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	text := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(text); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return text, f.Close()
}
