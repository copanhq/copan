# Agent releases

`copan-agent` is a Debian package in a small apt repository that
`copan-server` serves at `/apt`. Every monitored server checks it once an hour
and upgrades the agent with plain `apt-get`. Servers need Ubuntu 20.04 or later.

```
release machine                      copan-server            each monitored server
copan-release publish 0.3.0          /srv/copan-apt          copan-agent-update.timer, hourly
  build amd64 + arm64, package  ───▶ served at /apt    ◀───    apt-get update (this repo only)
  sign the index with gpg     rsync                            apt-get install --only-upgrade copan-agent
```

- **The signing key never leaves the release machine.** apt checks the
  repository against `/usr/share/keyrings/copan-agent.gpg`, so a compromised
  copan-server can hold updates back, but can't make a server install anything
  you didn't sign. The first install is the exception: `install.sh` and the
  public key come from copan-server over HTTPS.
- **A new version goes to `canary` first.** Servers follow `stable` unless
  they were installed with `--channel canary`. `promote` moves the same,
  already tested file to `stable`.
- **The updater doesn't depend on the agent.** If a release is broken, the
  next one still gets installed.
- There is no automatic rollback: fix forward with a new version. A server
  whose agent stopped reporting raises the "Agent silent" alert after 3 minutes.

## One-time setup

You need Go, `gpg` and `rsync` on the release machine, and SSH access to the
monitoring host.

1. Create the signing key. gpg asks for a passphrase:

   ```bash
   gpg --quick-generate-key "Copan apt repository" rsa4096 sign never
   ```

   RSA because every supported Ubuntu's apt can check it. Print its
   40 character fingerprint:

   ```bash
   gpg --list-secret-keys --with-colons "Copan apt repository" | awk -F: '/^fpr/ {print $10; exit}'
   ```

2. Back the key up offline. Whoever has it and its passphrase can run code as
   root on every monitored server; without it you have to reinstall the agents
   with a new key.

   ```bash
   gpg --armor --export-secret-keys "Copan apt repository" > copan-apt-secret.asc
   ```

   Move that file to offline storage. Never put it on the copan-server host.

3. On the monitoring host, create the directory `copan-server` serves, owned
   by the user you connect as:

   ```bash
   sudo install -d -m 0755 -o "$USER" /srv/copan-apt
   ```

4. On the release machine, in your shell profile:

   ```bash
   export COPAN_APT_KEY=<the fingerprint>
   export COPAN_APT_REMOTE=monitor.example.com:/srv/copan-apt
   export GPG_TTY=$(tty)
   ```

The repository itself is kept in `~/copan-apt` (`COPAN_APT_REPO`). Back it up
too: `copan-release` never reads it back from the server, because signing what
the server claims to have would defeat the signature.

## Releasing

From a clean checkout:

```bash
go run ./cmd/copan-release publish 0.3.0
```

That runs the agent's tests, builds and packages both architectures, adds them
to `canary`, signs, and uploads. The canary servers upgrade within the next
hour or two; their version shows on the dashboard's **Servers** page. When
they look good:

```bash
go run ./cmd/copan-release promote 0.3.0
```

`copan-release list` shows what is in each channel. A published version can't
be replaced or go back: publish a higher one. `publish -channel stable` skips
the canary.

## On a server

```bash
systemctl list-timers copan-agent-update.timer     # when it looks next
journalctl -u copan-agent-update.service           # what the last runs did
sudo systemctl start copan-agent-update.service    # upgrade now
```

- Switch to another channel: run `install.sh` with `--channel canary` or
  `--channel stable`. A server that moves from canary to stable keeps its
  version until stable has a newer one.
- Turn automatic upgrades off: `sudo systemctl disable --now
  copan-agent-update.timer`. Package upgrades keep it off. A normal
  `apt upgrade` still upgrades the agent.
- Go back to an older version by hand, with the timer off:
  `sudo apt-get install --allow-downgrades copan-agent=0.2.0`.
- The update service failing (`systemctl --failed`) means the repository was
  unreachable, its signature didn't match, or apt itself is stuck on that host
  (`sudo dpkg --configure -a`).
- The repository can only provide `copan-agent`: a pin in
  `/etc/apt/preferences.d/copan-agent` rules out everything else.

## Moving from an install without apt

Agents installed before the package (a binary in `/usr/local/bin`) don't
upgrade themselves to it. Publish a release to `stable`, deploy the new
`copan-server`, then run once on each server:

```bash
curl -fsSL https://monitor.example.com/install.sh | sudo sh
```

It installs the package, removes the old binary, units and updater, and keeps
the config, token and queued data. `/var/lib/copan-server/dist` on the
monitoring host is no longer used.

## Rotating the key

The package carries the public keys, so a new key reaches the servers with a
release signed by the old one.

1. Create the new key and set `COPAN_APT_KEY=OLD,NEW`. The first key signs,
   servers trust both. Publish and promote a release.
2. Once every server runs that release, set `COPAN_APT_KEY=NEW` and publish
   and promote the next one.

If the key leaks, don't rely on this: whoever has it can sign as well as you
can. Create a new key, publish with it alone, and rerun `install.sh` on every
server, which installs the new public key.
