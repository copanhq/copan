// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/copanhq/copan/gen/copan/agent/v1"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// fakeBinary is a shell script that answers `version` like copan-agent.
func fakeBinary(version string) []byte {
	return []byte("#!/bin/sh\n[ \"$1\" = version ] && echo " + version + "\n")
}

func manifestFor(t *testing.T, version, arch string, bin []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(bin)
	b, err := json.Marshal(Manifest{Version: version, Arch: arch, SHA256: HashHex(sum[:]), Size: int64(len(bin))})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func skipWithoutShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell to run fake binaries")
	}
}

func TestVerify(t *testing.T) {
	pub, priv := newKey(t)
	pub2, priv2 := newKey(t)
	_, stranger := newKey(t)
	m := manifestFor(t, "0.2.0", "amd64", []byte("bin"))
	sig := Sign(priv, m)

	if got, err := Verify([]ed25519.PublicKey{pub}, m, sig); err != nil || got.Version != "0.2.0" || got.Arch != "amd64" || got.Size != 3 {
		t.Fatalf("good signature: %+v %v", got, err)
	}
	// Rotation: either compiled-in key verifies.
	if _, err := Verify([]ed25519.PublicKey{pub, pub2}, m, Sign(priv2, m)); err != nil {
		t.Errorf("second key: %v", err)
	}

	bad := append([]byte(nil), sig...)
	bad[10] ^= 1
	tampered := []byte(strings.Replace(string(m), "0.2.0", "0.3.0", 1))
	unknown := []byte(`{"version":"0.2.0","arch":"amd64","sha256":"` + strings.Repeat("a", 64) + `","size":3,"url":"x"}`)
	cases := map[string]struct {
		keys     []ed25519.PublicKey
		manifest []byte
		sig      []byte
		want     error
	}{
		"bad signature":      {[]ed25519.PublicKey{pub}, m, bad, ErrSignature},
		"tampered manifest":  {[]ed25519.PublicKey{pub}, tampered, sig, ErrSignature},
		"unknown key":        {[]ed25519.PublicKey{pub}, m, Sign(stranger, m), ErrSignature},
		"short signature":    {[]ed25519.PublicKey{pub}, m, sig[:32], ErrSignature},
		"no keys":            {nil, m, sig, ErrNoKeys},
		"plain ed25519 sig":  {[]ed25519.PublicKey{pub}, m, ed25519.Sign(priv, m), ErrSignature}, // no context prefix
		"unknown field":      {[]ed25519.PublicKey{pub}, unknown, Sign(priv, unknown), nil},
		"bad version format": {[]ed25519.PublicKey{pub}, manifestFor(t, "latest", "amd64", []byte("x")), nil, nil},
	}
	for name, c := range cases {
		s := c.sig
		if s == nil {
			s = Sign(priv, c.manifest)
		}
		_, err := Verify(c.keys, c.manifest, s)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
}

func TestManifestCheck(t *testing.T) {
	m := Manifest{Version: "0.2.0", Arch: "amd64"}
	for _, c := range []struct {
		current, arch string
		ok            bool
	}{
		{"0.1.0", "amd64", true},
		{"0.2.0-rc.1", "amd64", true},
		{"0.1.0-dev", "amd64", true},
		{"0.2.0", "amd64", false}, // same: not a reinstall
		{"0.3.0", "amd64", false}, // downgrade
		{"1.0.0", "amd64", false},
		{"0.1.0", "arm64", false}, // wrong arch
		{"dev", "amd64", false},   // not a version
	} {
		if err := m.Check(c.current, c.arch); (err == nil) != c.ok {
			t.Errorf("Check(%s, %s) = %v, want ok=%v", c.current, c.arch, err, c.ok)
		}
	}
}

func TestCompare(t *testing.T) {
	ordered := []string{"0.0.0-abc1234", "0.1.0-dev", "0.1.0-rc.1", "0.1.0-rc.2", "0.1.0-rc.10", "0.1.0", "v0.1.1", "0.2.0", "0.10.0", "1.0.0"}
	for i := range ordered {
		for j := range ordered {
			c, err := Compare(ordered[i], ordered[j])
			want := cmpInt(uint64(i), uint64(j))
			if err != nil || c != want {
				t.Errorf("Compare(%s, %s) = %d %v, want %d", ordered[i], ordered[j], c, err, want)
			}
		}
	}
	if c, _ := Compare("1.2.3+build.5", "1.2.3"); c != 0 {
		t.Error("build metadata must not count")
	}
	for _, bad := range []string{"", "1.2", "01.2.3", "1.2.3-", "1.2.3-a..b", "../1.2.3", "1.2.3/x", "latest"} {
		if ValidVersion(bad) {
			t.Errorf("ValidVersion(%q) = true", bad)
		}
	}
}

func TestParseKeys(t *testing.T) {
	pub, _ := newKey(t)
	pub2, _ := newKey(t)
	s := base64.StdEncoding.EncodeToString(pub) + ", " + base64.StdEncoding.EncodeToString(pub2)
	keys, err := ParseKeys(s)
	if err != nil || len(keys) != 2 || !keys[1].Equal(pub2) {
		t.Fatalf("ParseKeys: %v %v", keys, err)
	}
	if keys, err := ParseKeys(""); err != nil || len(keys) != 0 {
		t.Errorf("empty: %v %v", keys, err)
	}
	if _, err := ParseKeys("bm90IGEga2V5"); err == nil {
		t.Error("short key accepted")
	}
	if _, err := Keys(); err != nil {
		t.Errorf("compiled-in keys: %v", err)
	}
}

// ---- staging (agent side) ----

type release struct {
	version, arch string
	bin           []byte
	manifest, sig []byte
}

func newRelease(t *testing.T, priv ed25519.PrivateKey, version, arch string) release {
	bin := fakeBinary(version)
	m := manifestFor(t, version, arch, bin)
	return release{version, arch, bin, m, Sign(priv, m)}
}

func (r release) offer() *agentv1.AgentUpdate {
	return &agentv1.AgentUpdate{Version: r.version, Url: "/download/" + r.version + "/copan-agent-linux-" + r.arch, Manifest: r.manifest, Signature: r.sig}
}

// serve answers every request with body and counts them.
func serve(t *testing.T, body []byte) (*httptest.Server, *atomic.Int32) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

func newStager(t *testing.T, srv *httptest.Server, pub ed25519.PublicKey, version string) *Stager {
	return &Stager{
		Dir: filepath.Join(t.TempDir(), "update"), ServerURL: srv.URL, Version: version, Arch: "amd64",
		Keys: []ed25519.PublicKey{pub}, Log: quiet,
	}
}

func TestStage(t *testing.T) {
	skipWithoutShell(t)
	pub, priv := newKey(t)
	rel := newRelease(t, priv, "0.2.0", "amd64")
	srv, hits := serve(t, rel.bin)
	s := newStager(t, srv, pub, "0.1.0")

	if st := s.Status(); st.GetState() != agentv1.UpdateState_UPDATE_STATE_IDLE {
		t.Fatalf("initial status %v", st)
	}
	if err := s.Stage(t.Context(), rel.offer()); err != nil {
		t.Fatal(err)
	}
	if st := s.Status(); st.GetState() != agentv1.UpdateState_UPDATE_STATE_STAGED || st.GetVersion() != "0.2.0" {
		t.Errorf("status %v", st)
	}
	staged := filepath.Join(s.Dir, "copan-agent-0.2.0")
	if fi, err := os.Stat(staged); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("staged binary: %v %v", fi, err)
	}
	var rd Ready
	data, _ := os.ReadFile(filepath.Join(s.Dir, ReadyFile))
	if err := json.Unmarshal(data, &rd); err != nil || rd.File != "copan-agent-0.2.0" || string(rd.Manifest) != string(rel.manifest) {
		t.Errorf("ready: %+v %v", rd, err)
	}
	if hits.Load() != 1 {
		t.Errorf("%d downloads", hits.Load())
	}

	// A restarted agent (still old: the installer hasn't run) sees it staged.
	s2 := &Stager{Dir: s.Dir, Version: "0.1.0", Keys: s.Keys, Log: quiet}
	if st := s2.Status(); st.GetState() != agentv1.UpdateState_UPDATE_STATE_STAGED {
		t.Errorf("after restart: %v", st)
	}
}

func TestStageRejects(t *testing.T) {
	skipWithoutShell(t)
	pub, priv := newKey(t)
	_, stranger := newKey(t)
	good := newRelease(t, priv, "0.2.0", "amd64")

	badSig := good.offer()
	badSig.Signature = Sign(stranger, good.manifest)
	arm := newRelease(t, priv, "0.2.0", "arm64").offer()
	mislabeled := good.offer()
	mislabeled.Version = "0.3.0" // the offer says 0.3.0, the signature covers 0.2.0
	absolute := good.offer()
	absolute.Url = "https://evil.example/copan-agent"
	schemeless := good.offer()
	schemeless.Url = "//evil.example/copan-agent"
	lies := newRelease(t, priv, "0.2.0", "amd64")
	lies.bin = fakeBinary("0.9.9") // signed hash is of the 0.2.0 script

	for name, c := range map[string]struct {
		offer     *agentv1.AgentUpdate
		body      []byte
		downloads int32
	}{
		"bad signature": {badSig, good.bin, 0},
		"wrong arch":    {arm, good.bin, 0},
		"mislabeled":    {mislabeled, good.bin, 0},
		"absolute url":  {absolute, good.bin, 0},
		"// url":        {schemeless, good.bin, 0},
		"sha mismatch":  {good.offer(), fakeBinary("0.2.1"), 1},
		"too big":       {good.offer(), append(append([]byte(nil), good.bin...), "#xx\n"...), 1},
	} {
		t.Run(name, func(t *testing.T) {
			srv, hits := serve(t, c.body)
			s := newStager(t, srv, pub, "0.1.0")
			if err := s.Stage(t.Context(), c.offer); err == nil {
				t.Fatal("staged")
			}
			if st := s.Status(); st.GetState() != agentv1.UpdateState_UPDATE_STATE_FAILED || st.GetError() == "" {
				t.Errorf("status %v", st)
			}
			if hits.Load() != c.downloads {
				t.Errorf("%d downloads, want %d", hits.Load(), c.downloads)
			}
			if _, err := os.Stat(filepath.Join(s.Dir, ReadyFile)); err == nil {
				t.Error("ready file written")
			}
			// Rejected for good: a repeated offer does nothing.
			s.Offer(t.Context(), c.offer)
			time.Sleep(20 * time.Millisecond)
			if hits.Load() != c.downloads {
				t.Error("retried a rejected release")
			}
		})
	}
}

func TestStagedButConsumedGoesIdle(t *testing.T) {
	skipWithoutShell(t)
	pub, priv := newKey(t)
	rel := newRelease(t, priv, "0.2.0", "amd64")
	srv, hits := serve(t, rel.bin)
	s := newStager(t, srv, pub, "0.1.0")
	if err := s.Stage(t.Context(), rel.offer()); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(s.Dir, ReadyFile)) // the installer took it, no result for 0.2.0
	if st := s.Status(); st.GetState() != agentv1.UpdateState_UPDATE_STATE_IDLE {
		t.Fatalf("status %v", st)
	}
	if err := s.Stage(t.Context(), rel.offer()); err != nil || hits.Load() != 2 {
		t.Errorf("re-stage: %v, %d downloads", err, hits.Load())
	}
}

func TestOfferRefusesDowngrade(t *testing.T) {
	pub, priv := newKey(t)
	for _, v := range []string{"0.1.0", "0.0.9", "0.1.0-rc.1"} {
		rel := newRelease(t, priv, v, "amd64")
		srv, hits := serve(t, rel.bin)
		s := newStager(t, srv, pub, "0.1.0")
		s.Offer(t.Context(), rel.offer())
		time.Sleep(20 * time.Millisecond)
		if hits.Load() != 0 || s.Status().GetState() != agentv1.UpdateState_UPDATE_STATE_IDLE {
			t.Errorf("%s: downloaded %d, status %v", v, hits.Load(), s.Status())
		}
		// Stage itself checks too, against the signed manifest.
		if err := s.Stage(t.Context(), rel.offer()); err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Errorf("%s: Stage err = %v", v, err)
		}
	}
}

func TestStageRetriesTransient(t *testing.T) {
	pub, priv := newKey(t)
	rel := newRelease(t, priv, "0.2.0", "amd64")
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	s := newStager(t, srv, pub, "0.1.0")
	if err := s.Stage(t.Context(), rel.offer()); err == nil {
		t.Fatal("404 staged")
	}
	st := s.Status()
	if st.GetState() != agentv1.UpdateState_UPDATE_STATE_DOWNLOADING || !strings.HasPrefix(st.GetError(), "retrying") {
		t.Errorf("status %v", st)
	}
	if s.failed["0.2.0"] || s.retryAt["0.2.0"].IsZero() {
		t.Error("a 404 is not a permanent failure, but must back off")
	}
}

func TestDisabledWithoutKeys(t *testing.T) {
	s := &Stager{Dir: t.TempDir(), Version: "0.1.0"}
	if s.Enabled() || s.Status() != nil {
		t.Error("without keys the agent must not advertise self-update")
	}
	s.Offer(t.Context(), &agentv1.AgentUpdate{Version: "9.9.9"}) // no panic, nothing
}

func TestReportedWritesMarkerOnce(t *testing.T) {
	pub, _ := newKey(t)
	s := &Stager{Dir: filepath.Join(t.TempDir(), "u"), Version: "0.2.0", Keys: []ed25519.PublicKey{pub}, Log: quiet}
	s.Reported()
	var h Healthy
	data, err := os.ReadFile(filepath.Join(s.Dir, HealthyFile))
	if err != nil || json.Unmarshal(data, &h) != nil || h.Version != "0.2.0" {
		t.Fatalf("marker: %s %v", data, err)
	}
	os.Remove(filepath.Join(s.Dir, HealthyFile))
	s.Reported()
	if _, err := os.Stat(filepath.Join(s.Dir, HealthyFile)); err == nil {
		t.Error("marker rewritten on a later report")
	}
}

// ---- installing (root side) ----

type fixture struct {
	t       *testing.T
	dir     string // stands in for /var/lib/copan/update
	bin     string // stands in for /usr/local/bin/copan-agent
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	now     time.Time
	restart int
	// onRestart plays the restarted agent; nil = it never reports.
	onRestart func()
}

func newFixture(t *testing.T, installed string) *fixture {
	skipWithoutShell(t)
	pub, priv := newKey(t)
	f := &fixture{t: t, dir: filepath.Join(t.TempDir(), "update"), bin: filepath.Join(t.TempDir(), "copan-agent"), pub: pub, priv: priv, now: time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)}
	os.MkdirAll(f.dir, 0o700)
	if err := os.WriteFile(f.bin, fakeBinary(installed), 0o755); err != nil {
		t.Fatal(err)
	}
	return f
}

// stage does what the agent's Stager does, without the download.
func (f *fixture) stage(rel release) {
	f.t.Helper()
	os.WriteFile(filepath.Join(f.dir, stagedName(rel.version)), rel.bin, 0o755)
	b, _ := json.Marshal(Ready{Version: rel.version, File: stagedName(rel.version), Manifest: rel.manifest, Signature: rel.sig})
	os.WriteFile(filepath.Join(f.dir, ReadyFile), b, 0o600)
}

// agentReports writes the health marker as the given agent version would.
func (f *fixture) agentReports(version string) {
	b, _ := json.Marshal(Healthy{Version: version, At: f.now})
	os.WriteFile(filepath.Join(f.dir, HealthyFile), b, 0o600)
}

func (f *fixture) installer(version string) *Installer {
	return &Installer{
		Dir: f.dir, Bin: f.bin, Version: version, Arch: "amd64", Keys: []ed25519.PublicKey{f.pub}, Log: quiet,
		Timeout: 5 * time.Minute, Poll: 5 * time.Second,
		Now: func() time.Time { return f.now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			f.now = f.now.Add(d)
			return ctx.Err()
		},
		Restart: func(context.Context) error {
			f.restart++
			if f.onRestart != nil {
				f.onRestart()
			}
			return nil
		},
	}
}

func (f *fixture) installed() string {
	b, err := os.ReadFile(f.bin)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func (f *fixture) result() Result {
	r, _ := ReadResult(f.dir)
	return r
}

func (f *fixture) leftovers() []string {
	var out []string
	for _, d := range []string{f.dir, filepath.Dir(f.bin)} {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			switch e.Name() {
			case ResultFile, HealthyFile, "copan-agent", "copan-agent.prev":
			default:
				out = append(out, e.Name())
			}
		}
	}
	return out
}

func TestInstall(t *testing.T) {
	f := newFixture(t, "0.1.0")
	rel := newRelease(t, f.priv, "0.2.0", "amd64")
	f.stage(rel)
	f.agentReports("0.1.0") // the old agent's marker must not count
	f.onRestart = func() {
		if !strings.Contains(f.installed(), "0.2.0") {
			t.Error("restarted before the new binary was in place")
		}
		f.now = f.now.Add(40 * time.Second)
		f.agentReports("0.2.0")
	}

	if err := f.installer("0.1.0").Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.installed() != string(rel.bin) {
		t.Errorf("installed %q", f.installed())
	}
	if fi, _ := os.Stat(f.bin); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", fi.Mode())
	}
	if prev, _ := os.ReadFile(f.bin + ".prev"); string(prev) != string(fakeBinary("0.1.0")) {
		t.Errorf("prev %q", prev)
	}
	if r := f.result(); r.State != ResultInstalled || r.Version != "0.2.0" {
		t.Errorf("result %+v", r)
	}
	if f.restart != 1 {
		t.Errorf("%d restarts", f.restart)
	}
	if l := f.leftovers(); len(l) > 0 {
		t.Errorf("left behind: %v", l)
	}
	if err := f.installer("0.2.0").Run(t.Context()); !errors.Is(err, ErrNothingStaged) {
		t.Errorf("second run: %v", err)
	}

	// The restarted agent reports the installation.
	s := &Stager{Dir: f.dir, Version: "0.2.0", Keys: []ed25519.PublicKey{f.pub}, Log: quiet}
	if st := s.Status(); st.GetState() != agentv1.UpdateState_UPDATE_STATE_INSTALLED || st.GetVersion() != "0.2.0" {
		t.Errorf("agent status %v", st)
	}
}

func TestInstallRollback(t *testing.T) {
	f := newFixture(t, "0.1.0")
	old := f.installed()
	rel := newRelease(t, f.priv, "0.2.0", "amd64")
	f.stage(rel)
	start := f.now

	err := f.installer("0.1.0").Run(t.Context())
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	if f.installed() != old {
		t.Errorf("binary not restored: %q", f.installed())
	}
	if f.restart != 2 {
		t.Errorf("%d restarts, want 2 (new, then previous)", f.restart)
	}
	if waited := f.now.Sub(start); waited < 5*time.Minute || waited > 5*time.Minute+5*time.Second {
		t.Errorf("waited %s for the marker", waited)
	}
	r := f.result()
	if r.State != ResultRolledBack || r.Version != "0.2.0" || !strings.Contains(r.Error, "did not report") {
		t.Errorf("result %+v", r)
	}
	if l := f.leftovers(); len(l) > 0 {
		t.Errorf("left behind: %v", l)
	}

	// The old agent comes back, reports the rollback and won't stage 0.2.0 again.
	srv, hits := serve(t, rel.bin)
	s := &Stager{Dir: f.dir, ServerURL: srv.URL, Version: "0.1.0", Arch: "amd64", Keys: []ed25519.PublicKey{f.pub}, Log: quiet}
	if st := s.Status(); st.GetState() != agentv1.UpdateState_UPDATE_STATE_ROLLED_BACK || st.GetVersion() != "0.2.0" || st.GetError() == "" {
		t.Errorf("agent status %v", st)
	}
	s.Offer(t.Context(), rel.offer())
	time.Sleep(20 * time.Millisecond)
	if hits.Load() != 0 {
		t.Error("re-staged a release that was rolled back")
	}
}

func TestInstallRollbackOnCrashLoop(t *testing.T) {
	// The new binary starts but crashes before reporting: systemd restarts it
	// every 10s, nobody writes the marker, the installer gives up at 5m.
	f := newFixture(t, "0.1.0")
	f.stage(newRelease(t, f.priv, "0.2.0", "amd64"))
	f.onRestart = func() { f.agentReports("0.1.0") } // stale marker from a confused agent
	if err := f.installer("0.1.0").Run(t.Context()); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(f.installed(), "0.1.0") {
		t.Error("not rolled back")
	}
}

func TestInstallRejects(t *testing.T) {
	cases := map[string]func(f *fixture) release{
		"tampered binary": func(f *fixture) release {
			rel := newRelease(t, f.priv, "0.2.0", "amd64")
			f.stage(rel)
			bad := fakeBinary("0.2.0")
			bad[len(bad)-2] = '1' // same size, other content
			os.WriteFile(filepath.Join(f.dir, stagedName("0.2.0")), bad, 0o755)
			return rel
		},
		"bad signature": func(f *fixture) release {
			_, stranger := newKey(t)
			rel := newRelease(t, stranger, "0.2.0", "amd64")
			f.stage(rel)
			return rel
		},
		"downgrade": func(f *fixture) release {
			rel := newRelease(t, f.priv, "0.0.9", "amd64")
			f.stage(rel)
			return rel
		},
		"wrong arch": func(f *fixture) release {
			rel := newRelease(t, f.priv, "0.2.0", "arm64")
			f.stage(rel)
			return rel
		},
		"does not run": func(f *fixture) release {
			bin := fakeBinary("0.2.1") // validly signed, but prints the wrong version
			m := manifestFor(t, "0.2.0", "amd64", bin)
			rel := release{"0.2.0", "amd64", bin, m, Sign(f.priv, m)}
			f.stage(rel)
			return rel
		},
		"path in ready": func(f *fixture) release {
			rel := newRelease(t, f.priv, "0.2.0", "amd64")
			f.stage(rel)
			b, _ := json.Marshal(Ready{Version: "0.2.0", File: "../../etc/passwd", Manifest: rel.manifest, Signature: rel.sig})
			os.WriteFile(filepath.Join(f.dir, ReadyFile), b, 0o600)
			return rel
		},
		"symlink out of the directory": func(f *fixture) release {
			rel := newRelease(t, f.priv, "0.2.0", "amd64")
			f.stage(rel)
			outside := filepath.Join(t.TempDir(), "elsewhere")
			os.WriteFile(outside, rel.bin, 0o755)
			os.Remove(filepath.Join(f.dir, stagedName("0.2.0")))
			os.Symlink(outside, filepath.Join(f.dir, stagedName("0.2.0")))
			return rel
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "0.1.0")
			old := f.installed()
			setup(f)
			err := f.installer("0.1.0").Run(t.Context())
			if err == nil || errors.Is(err, ErrRolledBack) {
				t.Fatalf("err = %v", err)
			}
			if f.installed() != old {
				t.Error("installed binary changed")
			}
			if f.restart != 0 {
				t.Error("agent restarted")
			}
			if r := f.result(); r.State != ResultFailed || r.Error == "" {
				t.Errorf("result %+v", r)
			}
			if _, err := os.Stat(filepath.Join(f.dir, ReadyFile)); err == nil {
				t.Error("ready file left: the path unit would loop")
			}
		})
	}
}

func TestInstallResultIsNotWrittenThroughSymlink(t *testing.T) {
	f := newFixture(t, "0.1.0")
	victim := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(victim, []byte("root:x:0:0\n"), 0o644)
	os.Symlink(victim, filepath.Join(f.dir, ResultFile))
	_, stranger := newKey(t)
	f.stage(newRelease(t, stranger, "0.2.0", "amd64")) // rejected → result written
	f.installer("0.1.0").Run(t.Context())
	if b, _ := os.ReadFile(victim); string(b) != "root:x:0:0\n" {
		t.Errorf("wrote through a symlink: %q", b)
	}
}

func TestInstallRefusesSymlinkedDir(t *testing.T) {
	f := newFixture(t, "0.1.0")
	f.stage(newRelease(t, f.priv, "0.2.0", "amd64"))
	link := filepath.Join(t.TempDir(), "update")
	os.Symlink(f.dir, link)
	in := f.installer("0.1.0")
	in.Dir = link
	if err := in.Run(t.Context()); err == nil || errors.Is(err, ErrNothingStaged) {
		t.Errorf("err = %v", err)
	}
}

func TestInstallResumesAfterReboot(t *testing.T) {
	// Swapped in, then the machine rebooted before the marker: the new
	// binary's installer picks up where the old one stopped.
	f := newFixture(t, "0.2.0")
	os.WriteFile(f.bin+".prev", fakeBinary("0.1.0"), 0o755)
	rel := newRelease(t, f.priv, "0.2.0", "amd64")
	f.stage(rel)

	f.agentReports("0.2.0")
	if err := f.installer("0.2.0").Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := f.result(); r.State != ResultInstalled || f.restart != 0 {
		t.Errorf("result %+v, %d restarts", r, f.restart)
	}

	// Same, but the new agent never reports: back to .prev.
	f2 := newFixture(t, "0.2.0")
	os.WriteFile(f2.bin+".prev", fakeBinary("0.1.0"), 0o755)
	f2.stage(newRelease(t, f2.priv, "0.2.0", "amd64"))
	if err := f2.installer("0.2.0").Run(t.Context()); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(f2.installed(), "0.1.0") {
		t.Error("not rolled back to .prev")
	}
}

func TestInstallStopsWithoutLosingState(t *testing.T) {
	f := newFixture(t, "0.1.0")
	f.stage(newRelease(t, f.priv, "0.2.0", "amd64"))
	ctx, cancel := context.WithCancel(t.Context())
	f.onRestart = cancel // stopped (shutdown) while waiting for the marker
	if err := f.installer("0.1.0").Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, ReadyFile)); err != nil {
		t.Error("ready file removed: a reboot could not resume")
	}
}

func TestLoadKeys(t *testing.T) {
	pub, _ := newKey(t)
	pub2, _ := newKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "release-keys")

	keys, fromFile, err := LoadKeys(path, true)
	if err != nil || fromFile {
		t.Fatalf("missing file: %v %v (compiled-in keys expected)", fromFile, err)
	}

	b64 := base64.StdEncoding.EncodeToString
	os.WriteFile(path, []byte("# official\n"+b64(pub)+"\n\n"+b64(pub2)+"  # ours\n"), 0o644)
	keys, fromFile, err = LoadKeys(path, false)
	if err != nil || !fromFile || len(keys) != 2 || !keys[1].Equal(pub2) {
		t.Fatalf("keys file: %d keys, %v %v", len(keys), fromFile, err)
	}

	os.WriteFile(path, []byte("# self-update off\n"), 0o644)
	if keys, fromFile, err = LoadKeys(path, false); err != nil || !fromFile || len(keys) != 0 {
		t.Errorf("empty file must trust nothing: %d keys, %v", len(keys), err)
	}

	os.WriteFile(path, []byte(b64(pub)+","+b64(pub2)+"\n"), 0o644)
	if _, _, err := LoadKeys(path, false); err == nil {
		t.Error("two keys on a line accepted")
	}

	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		os.WriteFile(path, []byte(b64(pub)+"\n"), 0o644)
		if _, _, err := LoadKeys(path, true); err == nil || !strings.Contains(err.Error(), "owned by root") {
			t.Errorf("strict load of a file the agent user owns: %v", err)
		}
	}
}
