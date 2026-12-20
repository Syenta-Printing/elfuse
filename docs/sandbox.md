# Persistent Sandboxes

`scripts/elfuse-sandbox.py` provisions and runs persistent Linux environments
under `elfuse`. Each sandbox combines:

- A sealed, read-only Case-sensitive APFS `rootfs.dmg` volume (ULFO, mode `0400`)
  built from a `linux/arm64` OCI image plus optional tools (such as `kiro-cli`).
- A persistent isolated `home/` directory (mode `0700`) used for `HOME` and XDG
  state so credentials and settings do not collide with the host.
- A per-run ephemeral shadow overlay under `run/<pid>/` so multiple concurrent
  processes can share the same sealed rootfs safely. A reparented kqueue watcher
  detaches and removes `run/<pid>/` when `elfuse` exits.

The store lives at `$ELFUSE_SANDBOX_STORE` (default
`~/.local/share/elfuse/sandboxes`).

## Prerequisites

- `make elfuse` (requires `binutils` for `objcopy`)
- `brew install crane umoci`

## Usage

```sh
# Provision a sandbox with Linux aarch64 kiro-cli (optionally sharing host Kiro config/context)
scripts/elfuse-sandbox.py provision kiro-lab --kiro --account lab@syenta.com.au --share-host-kiro

# Or link host Kiro config/context into an existing sandbox (keeps auth isolated)
scripts/elfuse-sandbox.py link-kiro kiro-lab

# Authenticate inside the sandbox (isolated from host ~/.kiro)
scripts/elfuse-sandbox.py login kiro-lab

# Run commands inside the sandbox
scripts/elfuse-sandbox.py run kiro-lab kiro-cli --version
scripts/elfuse-sandbox.py run kiro-lab kiro-cli whoami

# provision installs the tools below by default (--no-tools skips it); this refreshes them
# Install Linux uv, git, Python, gh, and kubectl in the sandbox HOME, matching host versions
scripts/elfuse-sandbox.py link-tools kiro-lab

# Share host ~/.aws and ~/.kube (symlinks, read-write; opt-in)
scripts/elfuse-sandbox.py link-creds kiro-lab [--aws] [--kube]

# Print Zed agent_servers configuration snippet
scripts/elfuse-sandbox.py zed-config kiro-lab

# List or remove sandboxes
scripts/elfuse-sandbox.py list
scripts/elfuse-sandbox.py remove kiro-lab
```

`run` preserves the host working directory by default (unless `--workdir` is
given) and emits nothing to stdout before `execv`, so JSON-RPC stdio agents such
as `kiro-cli acp` work directly as Zed custom agents.

`provision` also installs a Linux CPython 3.12 (python-build-standalone, checksum-verified) into
the sealed rootfs at `/usr/local`, so `python3`, `python`, and `pip3` exist in every run and need no
HOME setup. `--no-tools` skips it.

`provision` runs `link-tools` as its last step unless given `--no-tools`; a failure there
leaves the sandbox provisioned and tells you to rerun `link-tools`.

`link-tools` cannot run the host's macOS `uv`, `git`, or `python` in the guest, so
it installs Linux aarch64 equivalents under the sandbox `home/.local`:

- `uv` and `uvx`: the release matching the host `uv --version` (latest if the host
  has none), checked against its published SHA-256.
- `git`: Ubuntu's package and library dependencies, fetched with `apt` inside the
  sandbox and unpacked to `home/.local/opt/git` behind a `home/.local/bin/git`
  wrapper. The wrapper trusts every directory (`safe.directory=*`) because host
  files are owned by a different uid than the guest user.
- `gh`: the release matching the host `gh --version`, checked against the release's
  checksums file.
- `kubectl`: the release matching the host client version, checked against its
  published SHA-256.
- `python`, `python3`: `uv python install` with the host's Python minor version.

Pass `--no-git`, `--no-python`, `--no-gh`, or `--no-kubectl` to skip one. `gh` and
`kubectl` start with no credentials; set `GH_TOKEN` or `KUBECONFIG` with `run --env`. `home/.local/bin` comes first in
the guest `PATH`. The rootfs stays sealed.

`link-creds` symlinks the host `~/.aws` and `~/.kube` into the sandbox HOME so
the guest uses your host credentials. The links are read-write, so the guest can
alter them, and anything running in the sandbox can read the secrets. It refuses
to replace a non-empty directory of the same name in the sandbox HOME. Exec
plugins that call host binaries (for example `aws eks get-token`) need a Linux
copy of that binary in the sandbox.

## Environment Isolation

`run` launches `elfuse` with `--clear-env` and sets `HOME`, `XDG_DATA_HOME`,
`XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and `XDG_STATE_HOME` inside the sandbox's
persistent `home/` directory. It also sets `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`,
`PATH`, `LANG=C.UTF-8`, `TERM`, and `TOKIO_WORKER_THREADS=4`.

## Validation

```sh
python3 scripts/test-elfuse-sandbox.py
```
