# Agent self-update

`copan-agent` updates itself from the dashboard, without giving the dashboard
server the power to run code on the fleet. A compromised copan-server can
withhold updates or offer old ones; it cannot make an agent install anything
that wasn't signed on the release machine.

## How it works

```
release machine (offline key)        copan-server                     each monitored server
copan-release sign ───────────────▶  release add: binary in          copan-agent (user copan)
  manifest.json + .sig                 dist/<version>/, manifest        ├ Report → Instructions.update
                                       + sig in agent_releases          ├ verify signature, arch, newer
                                     rollout: target, canary,           ├ download, check size + sha256
                                       max N in parallel                ├ chmod 0755, run `<new> version`
                                                                        └ write /var/lib/copan/update/ready
                                                                      copan-agent-update.path (root)
                                                                        └ copan-agent install-update
                                                                          ├ verify again, on its own copy
                                                                          ├ copan-agent → copan-agent.prev
                                                                          ├ rename new in, restart agent
                                                                          └ no report in 5 min → roll back
```

1. **Signed manifest.** Each release binary has a manifest
   `{"version","arch","sha256","size"}` signed with ed25519
   (`crypto/ed25519`, prefixed with a context string). The public keys are
   compiled into the agent: `internal/agent/update/keys.go`, two slots for
   rotation. A build without keys doesn't advertise self-update and is
   upgraded with `install.sh` only.
2. **The agent** (user `copan`, no write access to `/usr/local/bin`) gets the
   offer in `ReportResponse.instructions.update`. It verifies the signature
   *before* downloading, refuses other architectures, the same version and
   downgrades, and only fetches from a path on its own `server_url`. It
   downloads into `/var/lib/copan/update/`, checks size and SHA-256, runs
   `<new> version`, and writes `ready`. Progress goes back in
   `ReportRequest.update_status` (shown in the dashboard).
3. **The root installer** is `copan-agent install-update`, run by
   `copan-agent-update.service` when `copan-agent-update.path` sees `ready`.
   It is the installed, root-owned binary, so its keys and version decide. It
   reads the hand-over directory through an `os.Root` (no symlink can lead it
   out), copies the staged file into `/usr/local/bin` while hashing it and
   verifies *that copy*, so the copan user can't swap the file after the
   check. It keeps the old binary as `copan-agent.prev`, renames the new one
   in, restarts `copan-agent`, and waits for `healthy`, which the new agent
   writes after its first accepted Report. No marker within 5 minutes: it
   renames `.prev` back and restarts again. The outcome is written to
   `result.json`; the agent reports it. A rolled-back version is never staged
   again on that host.
4. **The rollout** offers the target version only to agents that report an
   older `agent_version` and send an update status. The canary server goes
   first; the rest wait until it runs the target. At most *N* servers hold an
   update slot at a time (a slot expires after 30 minutes without progress).
   Any failure or rollback pauses the rollout.

## One-time setup: the signing key

On the release machine (a laptop that never runs copan-server; keep the key
offline and backed up):

```bash
go run ./cmd/copan-release keygen -out ~/.copan/release-1.key
```

Put the printed public key into `internal/agent/update/keys.go`:

```go
var releaseKeys = "<the public key keygen printed>"
```

Commit it. Agents built from then on trust that key; ship one release with
`install.sh` (or `--binary`) so the fleet has it, and every later one can go
through the dashboard.

## Releasing

```bash
V=0.2.0
(cd web && npm ci && npm run build)
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$V" \
    -o dist/copan-agent-linux-$arch ./cmd/copan-agent
done
go run ./cmd/copan-release sign -key ~/.copan/release-1.key -version $V dist/copan-agent-linux-amd64 dist/copan-agent-linux-arm64
go run ./cmd/copan-release verify dist/copan-agent-linux-amd64 dist/copan-agent-linux-arm64
```

`-version` must be exactly what the binary prints for `copan-agent version`
(the agent and the installer both check). Copy the six files
(`copan-agent-linux-{amd64,arm64}` and their `.manifest.json`, `.manifest.sig`)
to the monitoring host and publish them:

```bash
sudo -u copan-server copan-server release add --latest /tmp/dist/copan-agent-linux-amd64 /tmp/dist/copan-agent-linux-arm64
```

That checks the signatures with the keys compiled into copan-server (or
`--pub KEY1,KEY2`), copies the binaries to
`$COPAN_DOWNLOAD_DIR/<version>/copan-agent-linux-<arch>`, and stores the
manifests. `--latest` also makes it the version `install.sh` downloads for new
servers. A published version can't be replaced by another binary: fix
forward with a new version.

Then in the dashboard, **Settings → Agent updates**: pick the version, a
canary server and how many may update at once, and start. Watch the agents
table; the servers page shows the same status per server.

## Rotating the key

1. Generate the new key, add its public key as the second entry in
   `keys.go` (`"OLD,NEW"`), release and roll out as usual, signed with the
   **old** key.
2. Once the whole fleet runs that release, sign the next one with the new key
   and drop the old public key from `keys.go`.

If a key leaks, do step 1 right away and step 2 as soon as the fleet has
updated; agents that never got the new key need `install.sh`.

## On a server

```bash
systemctl status copan-agent-update.path
journalctl -u copan-agent-update.service      # what the installer did
cat /var/lib/copan/update/result.json         # last outcome, as the agent reports it
```

- Stuck at **installing** (staged) for long: the path unit isn't enabled. An
  agent installed with an older `install.sh` doesn't have it; run
  `curl … | sudo sh` once.
- **Rolled back**: the new agent didn't get a Report accepted within 5 minutes
  (`journalctl -u copan-agent`). The host won't stage that version again;
  delete `result.json` to allow it.
- Manual rollback: `sudo mv /usr/local/bin/copan-agent.prev /usr/local/bin/copan-agent && sudo systemctl restart copan-agent`.
- To keep a server out of self-update: `systemctl disable --now copan-agent-update.path`.
