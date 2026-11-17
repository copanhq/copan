// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Command copan-release signs copan-agent releases with the ed25519 release
// key. The release workflow runs it in CI with the key from a protected
// GitHub environment; never on copan-server: the server only relays what this
// writes (docs/agent-updates.md).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/copanhq/copan/internal/agent/update"
)

const usage = `copan-release — sign copan-agent releases

Usage:
  copan-release keygen -out FILE
      new signing key; FILE holds the private key (0600): store it as the
      COPAN_RELEASE_KEY secret of the "release" GitHub environment, then delete
      it. The public key is printed: put it in internal/agent/update/keys.go
  copan-release sign (-key FILE | -key-env VAR) -version V BINARY...
      write BINARY.manifest.json and BINARY.manifest.sig for each binary;
      the architecture comes from the name (copan-agent-linux-amd64) or -arch
  copan-release verify -pub KEYS BINARY...
      check the manifest, signature and checksum of each binary
      (KEYS: comma-separated base64 public keys; default: this build's)
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(os.Stderr, "copan-release: %v\n", err)
		}
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("no command")
	}
	switch cmd, rest := args[0], args[1:]; cmd {
	case "keygen":
		return keygen(rest, stdout, stderr)
	case "sign":
		return sign(rest, stdout, stderr)
	case "verify":
		return verify(rest, stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return nil
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func keygen(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	flags.SetOutput(stderr)
	out := flags.String("out", "", "private key file to create (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen: -out is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err // never overwrite a key
	}
	_, err = fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed()))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, `private key: %s
public key:  %s

Next:
  gh secret set COPAN_RELEASE_KEY --env release < %s
  put the public key in internal/agent/update/keys.go and commit it
  delete %s (or keep it offline as a backup)
`, *out, base64.StdEncoding.EncodeToString(pub), *out, *out)
	return nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %04o; a signing key must be 0600", path, fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseKey(string(data), path)
}

func parseKey(text, from string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a copan-release key", from)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

var archFromName = regexp.MustCompile(`-linux-([a-z0-9]+)$`)

func sign(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("sign", flag.ContinueOnError)
	flags.SetOutput(stderr)
	keyFile := flags.String("key", "", "private key file from keygen")
	keyEnv := flags.String("key-env", "", "environment variable holding the private key (CI)")
	version := flags.String("version", "", "release version, as the binary prints it (required)")
	arch := flags.String("arch", "", "GOARCH, when the file name doesn't end in -linux-<arch>")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if (*keyFile == "") == (*keyEnv == "") || *version == "" || flags.NArg() == 0 {
		return errors.New("sign: one of -key or -key-env, -version and at least one binary are required")
	}
	if !update.ValidVersion(*version) {
		return fmt.Errorf("sign: %q is not a semantic version", *version)
	}
	var priv ed25519.PrivateKey
	var err error
	if *keyEnv != "" {
		v := os.Getenv(*keyEnv)
		if v == "" {
			return fmt.Errorf("sign: $%s is empty", *keyEnv)
		}
		priv, err = parseKey(v, "$"+*keyEnv)
	} else {
		priv, err = loadKey(*keyFile)
	}
	if err != nil {
		return err
	}
	for _, bin := range flags.Args() {
		a := *arch
		if a == "" {
			m := archFromName.FindStringSubmatch(filepath.Base(bin))
			if m == nil {
				return fmt.Errorf("%s: cannot tell the architecture from the name; pass -arch", bin)
			}
			a = m[1]
		}
		sum, size, err := update.HashFile(bin)
		if err != nil {
			return err
		}
		manifest, err := json.Marshal(update.Manifest{Version: *version, Arch: a, SHA256: sum, Size: size})
		if err != nil {
			return err
		}
		sig := update.Sign(priv, manifest)
		if _, err := update.Verify([]ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}, manifest, sig); err != nil {
			return fmt.Errorf("%s: self-check failed: %w", bin, err)
		}
		if err := os.WriteFile(bin+update.ManifestSuffix, manifest, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(bin+update.SignatureSuffix, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s: %s %s sha256 %s, %d bytes\n", bin, *version, a, sum, size)
	}
	return nil
}

func verify(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	pubs := flags.String("pub", "", "comma-separated base64 public keys (default: the keys compiled into this build)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	keys, err := update.Keys()
	if *pubs != "" {
		keys, err = update.ParseKeys(*pubs)
	}
	if err != nil {
		return err
	}
	for _, bin := range flags.Args() {
		m, err := update.ReadSigned(bin, keys)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s: OK %s %s\n", bin, m.Version, m.Arch)
	}
	return nil
}
