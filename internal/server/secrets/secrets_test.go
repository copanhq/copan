// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func box(t *testing.T, fill byte) *Box {
	t.Helper()
	b, err := New(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpen(t *testing.T) {
	b := box(t, 1)
	plain := []byte(`{"bot_token":"123:abc","chat_id":"-100"}`)
	s, err := b.Seal(ChannelConfig, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(s) || bytes.Contains(s, []byte("123:abc")) {
		t.Fatalf("sealed = %s", s)
	}
	if !json.Valid(s) {
		t.Errorf("sealed value is not JSON (it goes in a jsonb column): %s", s)
	}
	if s2, _ := b.Seal(ChannelConfig, plain); bytes.Equal(s, s2) {
		t.Error("two seals of the same value are equal: nonce reused")
	}
	got, err := b.Open(ChannelConfig, s)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open = %s, %v", got, err)
	}

	if _, err := b.Open("users.totp", s); err == nil {
		t.Error("opened a value sealed for another purpose")
	}
	if _, err := box(t, 2).Open(ChannelConfig, s); err == nil || !strings.Contains(err.Error(), "sealed with key "+b.ID()) {
		t.Errorf("wrong key: err = %v, want one naming key %s", err, b.ID())
	}
	// Flip a bit of the decoded ciphertext, not of its base64: the last
	// base64 character can carry padding bits the decoder ignores.
	var v sealed
	json.Unmarshal(s, &v)
	i := strings.LastIndex(v.Sealed, ":") + 1
	ct, err := base64.StdEncoding.DecodeString(v.Sealed[i:])
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)-1] ^= 1
	tampered, _ := json.Marshal(sealed{v.Sealed[:i] + base64.StdEncoding.EncodeToString(ct)})
	if _, err := b.Open(ChannelConfig, tampered); err == nil {
		t.Error("opened a tampered value")
	}

	// Stored before encryption: passed through, so the server can seal it.
	legacy := json.RawMessage(`{"bot_token":"1:x","chat_id":"2"}`)
	if got, err := b.Open(ChannelConfig, legacy); err != nil || !bytes.Equal(got, legacy) {
		t.Errorf("plaintext = %s, %v", got, err)
	}
	var none *Box
	if _, err := none.Open(ChannelConfig, s); err == nil {
		t.Error("opened a sealed value without a key")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	def := filepath.Join(dir, "state", "secret.key")

	// Nothing set, not allowed to create (a CLI command): an error.
	if _, _, _, err := Load(getenv, def, false); err == nil {
		t.Error("no key and create=false: no error")
	}
	if _, err := os.Stat(def); err == nil {
		t.Error("create=false created the key file")
	}

	// Nothing set: the default file is created, owner-only, and reused.
	b1, path, created, err := Load(getenv, def, true)
	if err != nil || !created || path != def {
		t.Fatalf("first load: %v %q %v", err, path, created)
	}
	if fi, _ := os.Stat(def); fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v, want 0600", fi.Mode().Perm())
	}
	b2, _, created, err := Load(getenv, def, true)
	if err != nil || created || b2.ID() != b1.ID() {
		t.Errorf("second load: %v created=%v, id %s vs %s", err, created, b2.ID(), b1.ID())
	}

	// An explicit file that doesn't exist is an error, not a new key.
	env[EnvKeyFile] = filepath.Join(dir, "typo.key")
	if _, _, _, err := Load(getenv, def, true); err == nil {
		t.Error("explicit missing key file: no error")
	}
	if _, err := os.Stat(env[EnvKeyFile]); err == nil {
		t.Error("explicit missing key file was created")
	}
	env[EnvKeyFile] = def
	if b, _, created, err := Load(getenv, "/nonexistent/x", true); err != nil || created || b.ID() != b1.ID() {
		t.Errorf("explicit file: %v %v", err, created)
	}

	// The key in the environment wins over files.
	env[EnvKey] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	if b, _, _, err := Load(getenv, def, true); err != nil || b.ID() != box(t, 7).ID() {
		t.Errorf("env key: %v", err)
	}
	for _, bad := range []string{"not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		env[EnvKey] = bad
		if _, _, _, err := Load(getenv, def, true); err == nil {
			t.Errorf("bad key %q accepted", bad)
		}
	}
}
