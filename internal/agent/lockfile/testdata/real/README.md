# Real lock files

Written by the real tools, not by hand, for one manifest per ecosystem.
`TestRealLocksAgree` checks that every tool reports the same packages, with the
same direct and dev flags, as the reference (`npm`, `uv`).

The JavaScript manifest covers a scoped package, an `npm:` alias (`lp`), two
versions of one package (`ms@2.1.3` direct, `ms@2.0.0` under `debug`), peer
dependencies (`react-dom` → `react`), dev-only transitive packages (under
`chalk`), and a package needed by both prod and dev (`has-flag`). The Python
manifest has the same shape: `packaging` is direct and also needed by `pytest`.

Regenerate after changing a manifest (from this directory):

```bash
(cd npm && npm install --package-lock-only --ignore-scripts)
(cd pnpm && pnpm install --lockfile-only --ignore-scripts)
(cd yarn1 && npx -y yarn@1.22.21 install --ignore-scripts && rm -rf node_modules)
(cd yarn4 && touch yarn.lock && corepack yarn@4.10.3 install --mode=update-lockfile && rm -rf .yarn)
(cd bun && npx -y bun@1.3.1 install --lockfile-only --ignore-scripts)
(cd uv && uv lock)
(cd poetry && uvx poetry@2.2.1 lock)
```

Tool versions used: npm 11.6, pnpm 11.18 (lockfile 9.0), Yarn 1.22.21, Yarn
4.10.3, Bun 1.3.1, uv 0.9.26, Poetry 2.2.1.
