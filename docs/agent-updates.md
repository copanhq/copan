# Agent self-update

`copan-agent` updates itself from the dashboard, without giving the dashboard
server the power to run code on the fleet. A compromised copan-server can
withhold updates or offer old ones; it cannot make an agent install anything
that wasn't signed with the release key.

For most installs there is nothing to set up: official releases are signed in
CI and the agents already trust that key. Releasing is

```bash
git tag v0.3.0 && git push origin v0.3.0      # CI builds, signs, publishes (after approval)
sudo -u copan-server copan-server release add --latest v0.3.0
```

then **Settings → Agent updates → Start rollout**.

## How it works

```
GitHub Actions (release key)         copan-server                     each monitored server
tag v* → build, copan-release sign ▶ release add v0.3.0: fetch,      copan-agent (user copan)
  GitHub release: binaries,            verify, binary in                ├ Report → Instructions.update
  .manifest.json, .manifest.sig        dist/<version>/, manifest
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
   (`crypto/ed25519`, prefixed with a context string) by the release workflow.
   Which keys a host trusts: `/etc/copan/release-keys` if it exists (root-owned,
   written by `install.sh --release-key` / `--no-self-update`), otherwise the
   official keys compiled into the agent (`internal/agent/update/keys.go`).
   An agent with no trusted key doesn't advertise self-update and is upgraded
   with `install.sh` only.
2. **The agent** (user `copan`, no write access to `/usr/local/bin`) gets the
   offer in `ReportResponse.instructions.update`. It verifies the signature
   *before* downloading, refuses other architectures, the same version and
   downgrades, and only fetches from a path on its own `server_url`. It
   downloads into `/var/lib/copan/update/`, checks size and SHA-256, runs
   `<new> version`, and writes `ready`. Progress goes back in
   `ReportRequest.update_status` (shown in the dashboard).
3. **The root installer** is `copan-agent install-update`, run by
   `copan-agent-update.service` when `copan-agent-update.path` sees `ready`.
   It is the installed, root-owned binary, so its keys and version decide; it
   refuses a keys file that isn't root's alone (a key the copan user could add
   would let it have root install anything). It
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

## Who needs a key

| You | Key to manage |
| --- | --- |
| Run the official builds (`install.sh` from your server, releases from this repo) | None. Agents trust the official key. |
| Maintain this repository and its releases | The official key, once: it lives only in the `release` GitHub environment. |
| Build and sign your own agents (a fork, patches) | Your own key, in your fork's `release` environment, and `install.sh --release-key YOUR_KEY` on your servers (or your public key in your fork's `keys.go`). |
| Don't want self-update on a server | None: `install.sh --no-self-update`, or `systemctl disable --now copan-agent-update.path`. |

Never share a private key between organizations: whoever holds it can sign
releases for every fleet that trusts it. Never put it on the copan-server
host: that is the machine this design assumes can be compromised.

## One-time setup (repository maintainers)

1. Create the key and store it as a secret of a protected environment:

   ```bash
   go run ./cmd/copan-release keygen -out release.key
   gh secret set COPAN_RELEASE_KEY --env release < release.key
   ```

   In GitHub, **Settings → Environments → release**: add required reviewers
   and limit deployment branches and tags to `v*`. Then delete `release.key`,
   or keep it offline as a backup. Don't leave it in the checkout.

2. Put the printed public key into `internal/agent/update/keys.go` and commit:

   ```go
   var releaseKeys = "<the public key keygen printed>"
   ```

3. Ship one release with `install.sh` (or `--binary`) so the fleet runs an
   agent with the key and the update units; every later one goes through the
   dashboard.

The release workflow refuses to run while `keys.go` is empty, and checks that
the secret matches it.

## Releasing

```bash
git tag v0.3.0
git push origin v0.3.0
```

`.github/workflows/release.yml` waits for a reviewer, then builds
`copan-agent` and `copan-server` for amd64 and arm64 with `main.version=0.3.0`,
signs the agents, verifies them against `keys.go`, and publishes a GitHub
release with the binaries, `.sha256`, `.manifest.json` and `.manifest.sig`.

On the monitoring host:

```bash
sudo -u copan-server copan-server release add --latest v0.3.0
```

That downloads the release (`--from URL` or `COPAN_RELEASE_URL` for a mirror
or fork), checks the signatures with the official keys (`--pub` or
`COPAN_RELEASE_KEYS` for your own), copies the binaries to
`$COPAN_DOWNLOAD_DIR/<version>/copan-agent-linux-<arch>` and stores the
manifests. `--latest` also makes it what `install.sh` downloads for new
servers. Without access to GitHub, copy the files over and pass the paths:
`copan-server release add --latest copan-agent-linux-amd64 copan-agent-linux-arm64`.
A published version can't be replaced by another binary: fix forward with a
new version.

Then **Settings → Agent updates**: pick the version, a canary server and how
many may update at once, and start. Watch the agents table; the servers page
shows the same status per server.

### Signing by hand

Without GitHub Actions, sign on a machine that holds the key:

```bash
go run ./cmd/copan-release sign -key release.key -version 0.3.0 dist/copan-agent-linux-amd64 dist/copan-agent-linux-arm64
go run ./cmd/copan-release verify dist/copan-agent-linux-amd64 dist/copan-agent-linux-arm64
```

`-version` must be exactly what the binary prints for `copan-agent version`.

## Rotating the key

1. Generate a new key. Add its public key as a second entry in `keys.go`
   (`"OLD,NEW"`), release and roll out as usual, still signed with the old key.
2. Once the whole fleet runs that release, replace `COPAN_RELEASE_KEY` with
   the new private key and drop the old public key from `keys.go`.

If the key leaks, do step 1 right away and step 2 as soon as the fleet has
updated. Hosts with their own `/etc/copan/release-keys` need it edited, or
`install.sh --release-key NEW_KEY` rerun.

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
- To keep a server out of self-update: `install.sh --no-self-update`, or
  `systemctl disable --now copan-agent-update.path`.
- Which keys a host trusts: `cat /etc/copan/release-keys`; no file means the
  official keys compiled into the agent.
