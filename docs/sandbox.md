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

# Share host ~/.aws and ~/.kube (symlinks, read-write; opt-in)
scripts/elfuse-sandbox.py link-creds kiro-lab [--aws] [--kube]

# Share host ~/.ssh: keys, known_hosts and config (opt-in; --no-ssh stops it)
scripts/elfuse-sandbox.py link-creds kiro-lab --ssh

# Or forward the host ssh-agent, keeping keys on the host (--no-ssh-agent stops it)
scripts/elfuse-sandbox.py link-creds kiro-lab --ssh-agent

# Print Zed agent_servers configuration snippet
scripts/elfuse-sandbox.py zed-config kiro-lab

# List or remove sandboxes
scripts/elfuse-sandbox.py list
scripts/elfuse-sandbox.py remove kiro-lab
```

`run` preserves the host working directory by default (unless `--workdir` is
given) and emits nothing to stdout before `execv`, so JSON-RPC stdio agents such
as `kiro-cli acp` work directly as Zed custom agents.

## Developer Tools

`provision` builds these into the rootfs before sealing it, so they are on
`PATH` in every run of every sandbox built from then on, with nothing written
to HOME. `--no-tools` skips them.

| Tool | Source |
|------|--------|
| `git`, `python3`, `python`, `pip3`, `venv`, `curl`, `jq`, `ssh` | The image's `apt`, run under `elfuse` against the unsealed rootfs |
| `gcc`, `g++`, `make`, `cmake`, `ninja`, `pkg-config`; Python, zlib, and Qhull headers | The image's `apt`, so `uv` can build packages that have no linux/arm64 wheel (such as `gdstk`) |
| `uv`, `uvx` | Linux release 0.13.2 (`UV_VERSION`), SHA-256 checked |
| `python3.14` | `uv python install` under `elfuse`, into `/opt/uv/python` with the link in `/usr/local/bin`; `uv` finds it on `PATH` |
| `gh` | Linux release matching the host `gh --version`, checked against the release checksums |
| `kubectl` | Linux release matching the host client version, SHA-256 checked |
| `aws` | AWS CLI v2 bundle matching the host `aws --version`, under `/usr/local/aws-cli`; HTTPS only, since AWS publishes no checksum |
| `node`, `npm`, `npx` | Node.js Linux release matching the host `node --version`, checked against the release's `SHASUMS256.txt`, unpacked under `/usr/local` the way nodejs.org lays out a system install |

`gh`, `kubectl` and `aws` fall back to the latest release, and `node` to the
latest LTS, when the host lacks the tool. The host's own binaries are macOS
executables and cannot run in the guest. An existing sandbox picks the tools
up only by being rebuilt with `provision --force`, because its rootfs is
sealed; HOME is kept.

`/etc/gitconfig` in the rootfs sets `safe.directory = *`. Host files belong to
the host uid while the guest runs as root, so git would otherwise refuse every
host repository as having dubious ownership.

`/usr/local/bin/aws` is a shell wrapper rather than the installer's symlink.
The bundle finds its libraries through `/proc/self/exe`, which elfuse reports
without resolving symlinks, so a symlinked `aws` looks for `libpython` beside
the link. The AWS CRT seeds its RNG from CPU timing jitter and aborts if the
counter does not move; a guest forked by an elfuse without the fork-child
`CNTKCTL_EL1` fix reads the counter as 0, so `aws` aborts in any shell a guest
starts.

`home/.local/bin` comes first in the guest `PATH`, for tools installed there
with `uv tool install` or `pip install --user`.

`link-creds` symlinks the host `~/.aws` and `~/.kube` into the sandbox HOME so
the guest uses your host credentials. The links are read-write, so the guest can
alter them, and anything running in the sandbox can read the secrets. It refuses
to replace a non-empty directory of the same name in the sandbox HOME. Exec
plugins that call host binaries (for example `aws eks get-token`) need a Linux
copy of that binary in the sandbox.

`link-creds --ssh-agent` records in `sandbox.json` that every `run` passes the
host's `SSH_AUTH_SOCK` to the guest, so `ssh` and `git` over SSH sign with the
keys loaded in the host agent while the private keys stay on the host. Anything
in the sandbox can ask the agent to sign while a run is live. The socket is
read at each run, because launchd names a new one per login, and passed under
its `/private/var` spelling: the guest reads `/var` from the sysroot.

`link-creds --ssh` shares the host `~/.ssh` itself, private keys included, so
anything in the sandbox can read the keys, not only use them. Every run then
does three things in the guest's view:

- Root's passwd home is the sandbox HOME, so OpenSSH, which takes `~` from the
  passwd entry rather than `$HOME`, looks in `HOME/.ssh`.
- `HOME/.ssh` holds one link per host `~/.ssh` entry, refreshed each run. Writes
  to `known_hosts` go to the host file.
- The host `~/.ssh/config` is copied to the top of `/etc/ssh/ssh_config` in the
  run's shadow, where its values take precedence over the image defaults.

The config cannot stay at `~/.ssh/config`: OpenSSH refuses a user config, or
any `Include`d file, that its uid does not own, and the guest's root sees every
host file as owned by the host user. A host config that uses macOS-only options
such as `UseKeychain` needs `IgnoreUnknown UseKeychain` at its top, or Linux
`ssh` rejects it.

## Environment Isolation

`run` launches `elfuse` with `--clear-env` and sets `HOME`, `XDG_DATA_HOME`,
`XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and `XDG_STATE_HOME` inside the sandbox's
persistent `home/` directory. It also sets `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`,
`PATH`, `LANG=C.UTF-8`, `TERM`, and `TOKIO_WORKER_THREADS=4`.

## Validation

```sh
python3 scripts/test-elfuse-sandbox.py
```
