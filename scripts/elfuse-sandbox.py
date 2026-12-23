#!/usr/bin/env python3
"""Provision and run persistent sandbox environments under elfuse.

Each sandbox pairs a sealed, read-only Case-sensitive APFS rootfs volume
(built from an OCI image and optional tool payloads such as kiro-cli) with a
persistent isolated HOME directory and per-run ephemeral shadow overlays.

The store is $ELFUSE_SANDBOX_STORE (default ~/.local/share/elfuse/sandboxes):

  <store>/
    .elfuse-sandbox-store
    <name>/
      sandbox.json       metadata: name, base_image, digest, account, env, user
      rootfs.dmg         sealed read-only ULFO image (mode 0400)
      home/              persistent isolated HOME (mode 0700)
      run/<pid>/         per-run mountpoint and ephemeral shadow file
"""

import contextlib
import fcntl
import glob
import hashlib
import json
import os
import plistlib
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile

PLATFORM = "linux/arm64"
VOLUME_SIZE = "64g"
DEFAULT_IMAGE = "ubuntu:24.04"
DEFAULT_KIRO_URL = (
    "https://desktop-release.q.us-east-1.amazonaws.com/latest/"
    "kirocli-aarch64-linux.zip"
)
DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DEFAULT_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
HOST_CA_BUNDLE = "/etc/ssl/cert.pem"
STORE_MARKER = ".elfuse-sandbox-store"
WATCHER_DETACH_SECONDS = 10
MAXSYMLINKS = 40
UV_RELEASES = "https://github.com/astral-sh/uv/releases"
UV_TARGET = "uv-aarch64-unknown-linux-musl"
# Pinned rather than matched to the host: projects pin uv and its uv_build
# backend (Data-Pipeline's ADR-0002 says 0.13.2), and a host uv from Homebrew
# lags the release.
UV_VERSION = "0.13.2"
GH_RELEASES = "https://github.com/cli/cli/releases"
GH_LATEST_API = "https://api.github.com/repos/cli/cli/releases/latest"
K8S_RELEASES = "https://dl.k8s.io/release"
NODE_DIST = "https://nodejs.org/dist"
# The parts of a Node.js release archive that go under /usr/local; the
# top-level README, LICENSE and CHANGELOG stay out.
NODE_TREES = ("bin", "include", "lib", "share")
AWS_CLI_URL = "https://awscli.amazonaws.com/awscli-exe-linux-aarch64{suffix}.zip"
APT_PACKAGES = (
    "git",
    "python3",
    "python3-pip",
    "python3-venv",
    "python-is-python3",
    "ca-certificates",
    "curl",
    "jq",
    "openssh-client",
    # A toolchain for Python packages without a linux/arm64 wheel, which uv
    # builds from source: gdstk, for one, needs CMake, zlib, and Qhull.
    "build-essential",
    "pkg-config",
    "cmake",
    "ninja-build",
    "python3-dev",
    "zlib1g-dev",
    "libqhull-dev",
)
# Pythons newer than the image's, installed by uv into the rootfs. uv finds
# them on PATH, so a project that requires one runs without a download into
# HOME.
UV_PYTHONS = ("3.14",)
UV_PYTHON_DIR = "/opt/uv/python"
# Host files belong to the host uid, not the guest user, so git would refuse
# every repository on the host as having dubious ownership.
ROOTFS_GITCONFIG = "[safe]\n\tdirectory = *\n"
ATTACH = ["hdiutil", "attach", "-quiet", "-nobrowse", "-noverify"]
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
XDG_SUBDIRS = (
    ".local/share",
    ".config",
    ".cache",
    ".local/state",
    ".kiro/agents",
)
USAGE = """\
usage: elfuse-sandbox.py provision NAME [--image REF] [--kiro] [--kiro-url URL] [--account EMAIL] [--share-host-kiro] [--no-tools] [--force]
       elfuse-sandbox.py link-kiro NAME [--host-home DIR]
       elfuse-sandbox.py link-creds NAME [--aws] [--kube] [--ssh | --no-ssh] [--ssh-agent | --no-ssh-agent] [--host-home DIR]
       elfuse-sandbox.py run NAME [--workdir GUEST_DIR] [--env KEY=VALUE]... [--] CMD [ARG...]
       elfuse-sandbox.py login NAME [--account EMAIL] [--license pro|free] [--region REGION] [--use-device-flow]
       elfuse-sandbox.py list
       elfuse-sandbox.py remove NAME
       elfuse-sandbox.py zed-config NAME [--agent-name NAME] [--default-mode MODE] [--trust-all-tools]
The store is $ELFUSE_SANDBOX_STORE (default ~/.local/share/elfuse/sandboxes)."""


class Error(Exception):
    """A failure main reports as one line on stderr, without a traceback."""


def tool(*args, **kwargs):
    """Run a command, raising Error if it is missing or exits nonzero."""
    try:
        return subprocess.run(args, check=True, **kwargs)
    except FileNotFoundError:
        raise Error(f"{args[0]} not found (brew install crane umoci)") from None
    except subprocess.CalledProcessError as e:
        raise Error(f"{args[0]} {args[1]} exited {e.returncode}") from None


def output(*args):
    """Run a command and return its stdout as bytes."""
    return tool(*args, stdout=subprocess.PIPE).stdout


def detach(mnt):
    """Detach a volume only this process uses, by force if it must."""
    if not os.path.ismount(mnt):
        return
    for force in ([], ["-force"]):
        if subprocess.run(["hdiutil", "detach", "-quiet", *force, mnt]).returncode == 0:
            return


def validate_name(name):
    """Validate a sandbox name so it stays a single safe path component."""
    if not NAME_RE.match(name):
        raise Error(f"invalid sandbox name {name!r}")
    return name


def store_root():
    """Return $ELFUSE_SANDBOX_STORE, or the default store path, unresolved."""
    default = os.path.expanduser("~/.local/share/elfuse/sandboxes")
    return os.environ.get("ELFUSE_SANDBOX_STORE") or default


def open_store():
    """Return the store's resolved path, creating and marking it if needed."""
    os.makedirs(store_root(), exist_ok=True)
    store = os.path.realpath(store_root())
    marker = os.path.join(store, STORE_MARKER)
    if not os.path.isfile(marker):
        if set(os.listdir(store)) - {STORE_MARKER}:
            raise Error(f"{store} is not empty and not an elfuse-sandbox store")
        os.chmod(store, 0o700)
        open(marker, "w").close()
    return store


def share_store(store):
    """Take the store lock shared and return its file descriptor."""
    lock = os.open(os.path.join(store, STORE_MARKER), os.O_RDONLY)
    fcntl.flock(lock, fcntl.LOCK_SH)
    return lock


def relative_target(link_relpath, target):
    """Return an absolute symlink target rewritten relative to the link."""
    rel = os.path.normpath(target).lstrip("/")
    return "../" * link_relpath.count("/") + rel or "."


def resolve_in_root(root, guest_path, follow_last=True):
    """Return the host path of guest_path inside root."""
    parts = [p for p in guest_path.split("/") if p not in ("", ".")]
    resolved = []
    links = MAXSYMLINKS
    while parts:
        name = parts.pop(0)
        if name == "..":
            if resolved:
                resolved.pop()
            continue
        host = os.path.join(root, *resolved, name)
        if (parts or follow_last) and os.path.islink(host):
            links -= 1
            if links < 0:
                raise Error(f"too many links in {guest_path}")
            target = os.readlink(host)
            if target.startswith("/"):
                resolved = []
            parts = [p for p in target.split("/") if p not in ("", ".")] + parts
            continue
        resolved.append(name)
    return os.path.join(root, *resolved)


def is_guest_exec(rootfs, guest_path):
    """Return whether guest_path is an executable file in rootfs."""
    host = resolve_in_root(rootfs, guest_path)
    return os.path.isfile(host) and bool(os.stat(host).st_mode & 0o111)


def find_command(cmd, path, workdir, is_exec):
    """Return cmd as the absolute guest path inside rootfs."""
    if "/" in cmd:
        dirs, missing = [""], "is not an executable file in the sandbox"
    else:
        dirs, missing = path.split(":"), f"not found in PATH {path}"
    for d in dirs:
        candidate = os.path.join(workdir, d, cmd) if workdir else os.path.join(d, cmd)
        if not candidate.startswith("/"):
            candidate = "/" + candidate
        candidate = os.path.normpath(candidate)
        if is_exec(candidate):
            return candidate
    raise Error(f"run: {cmd} {missing}")


def is_home_exec(home, path):
    """Return whether path is an executable file under the sandbox HOME."""
    real = os.path.realpath(path)
    return (
        real.startswith(os.path.join(os.path.realpath(home), ""))
        and os.path.isfile(real)
        and os.access(real, os.X_OK)
    )


def wrap_script(argv, home):
    """Run a #! script from HOME through /bin/sh, since elfuse loads only ELF."""
    if argv[0].startswith("/") and is_home_exec(home, argv[0]):
        with open(argv[0], "rb") as f:
            if f.read(2) == b"#!":
                return ["/bin/sh"] + argv
    return argv


def load_json(path):
    """Return the parsed contents of a JSON file."""
    with open(path) as f:
        return json.load(f)


def fixup_rootfs(root):
    """Rewrite absolute symlinks relative and remove host-fallback /etc files."""
    original_modes = {}
    dirs = [root]
    while dirs:
        path = dirs.pop()
        mode = stat.S_IMODE(os.lstat(path).st_mode)
        if mode & stat.S_IRWXU != stat.S_IRWXU:
            original_modes[path] = mode
            os.chmod(path, mode | stat.S_IRWXU)
        for entry in list(os.scandir(path)):
            if entry.is_dir(follow_symlinks=False):
                dirs.append(entry.path)
            elif entry.is_symlink():
                target = os.readlink(entry.path)
                if target.startswith("/"):
                    os.unlink(entry.path)
                    link_relpath = os.path.relpath(entry.path, root)
                    os.symlink(relative_target(link_relpath, target), entry.path)
    for name in ("hosts", "resolv.conf"):
        path = resolve_in_root(root, f"/etc/{name}", follow_last=False)
        if os.path.lexists(path) and not stat.S_ISDIR(os.lstat(path).st_mode):
            os.unlink(path)
    for path, mode in reversed(original_modes.items()):
        os.chmod(path, mode)


def ensure_ca_bundle(rootfs):
    """Ensure /etc/ssl/certs/ca-certificates.crt exists inside rootfs."""
    dest = resolve_in_root(rootfs, DEFAULT_CA_BUNDLE, follow_last=False)
    if os.path.isfile(dest) and os.path.getsize(dest) > 0:
        return
    if not os.path.isfile(HOST_CA_BUNDLE):
        raise Error(f"CA bundle missing in image and host {HOST_CA_BUNDLE} not found")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.lexists(dest):
        os.unlink(dest)
    shutil.copyfile(HOST_CA_BUNDLE, dest)
    os.chmod(dest, 0o644)


def ensure_tmp_dirs(rootfs):
    """Ensure /tmp and /var/tmp exist with sticky world-writable mode."""
    for guest_dir in ("/tmp", "/var/tmp"):
        host_dir = resolve_in_root(rootfs, guest_dir)
        os.makedirs(host_dir, exist_ok=True)
        os.chmod(host_dir, 0o1777)


def ensure_home_dirs(home):
    """Create the persistent isolated HOME and XDG subdirectories."""
    os.makedirs(home, exist_ok=True)
    os.chmod(home, 0o700)
    for sub in XDG_SUBDIRS:
        path = os.path.join(home, sub)
        if not os.path.lexists(path):
            os.makedirs(path, exist_ok=True)


def _replace_with_symlink(dest, target):
    """Replace dest (file, symlink, or directory) with a symlink to target."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.islink(dest) or os.path.isfile(dest):
        os.unlink(dest)
    elif os.path.isdir(dest):
        shutil.rmtree(dest)
    os.symlink(target, dest)


def link_host_kiro(sandbox_home, host_home=None):
    """Share host Kiro config and context into sandbox_home, keeping auth isolated.

    Symlinks shared config/context directories (agents, steering, skills, and
    ~/.claude/hooks) and copies non-secret settings JSON files (cli.json,
    mcp.json) to avoid lockfile contention with the host. Leaves credentials,
    identities, sessions, logs, and enterprise-management isolated.
    """
    if host_home is None:
        host_home = os.path.expanduser("~")
    host_home = os.path.realpath(host_home)
    linked = []
    copied = []

    for rel in (".kiro/agents", ".kiro/steering", ".kiro/skills", ".claude/hooks"):
        src = os.path.join(host_home, rel)
        if os.path.isdir(src):
            dest = os.path.join(sandbox_home, rel)
            _replace_with_symlink(dest, src)
            linked.append(rel)

    settings_dir = os.path.join(sandbox_home, ".kiro", "settings")
    os.makedirs(settings_dir, exist_ok=True)
    cli_src = os.path.join(host_home, ".kiro", "settings", "cli.json")
    cli_dest = os.path.join(settings_dir, "cli.json")
    cli_data = {}
    if os.path.isfile(cli_src):
        with open(cli_src) as f:
            cli_data = json.load(f)
    # Preserve host agentEngine (defaulting to v3 if unset) and silence the
    # root warning inside the sandbox.
    cli_data.setdefault("chat.agentEngine", "v3")
    cli_data["app.warnOnElevatedPrivileges"] = False
    with open(cli_dest, "w") as f:
        json.dump(cli_data, f, indent=2)
        f.write("\n")
    os.chmod(cli_dest, 0o600)
    copied.append(".kiro/settings/cli.json")

    mcp_src = os.path.join(host_home, ".kiro", "settings", "mcp.json")
    if os.path.isfile(mcp_src):
        mcp_dest = os.path.join(settings_dir, "mcp.json")
        shutil.copy2(mcp_src, mcp_dest)
        copied.append(".kiro/settings/mcp.json")

    return {"linked": linked, "copied": copied}


def install_kiro(rootfs, url, work_dir):
    """Download and install Linux kiro-cli binaries into /usr/local/bin."""
    zip_path = os.path.join(work_dir, "kirocli.zip")
    print(f"Downloading kiro-cli from {url}", file=sys.stderr)
    try:
        urllib.request.urlretrieve(url, zip_path)
    except Exception as e:
        raise Error(f"failed to download kiro-cli from {url}: {e}") from None

    extract_dir = os.path.join(work_dir, "kirocli-extract")
    os.makedirs(extract_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(extract_dir)

    bin_dir = resolve_in_root(rootfs, "/usr/local/bin")
    os.makedirs(bin_dir, exist_ok=True)

    installed = []
    # Prefer files under a bin/ directory if present; otherwise top-level binaries.
    candidates = []
    for root, _dirs, files in os.walk(extract_dir):
        if os.path.basename(root) == "bin":
            for fname in files:
                candidates.append(os.path.join(root, fname))
    if not candidates:
        for root, _dirs, files in os.walk(extract_dir):
            for fname in files:
                if fname.startswith("kiro"):
                    candidates.append(os.path.join(root, fname))

    if not candidates:
        raise Error(f"no kiro binaries found in archive from {url}")

    for src in sorted(candidates):
        dest = os.path.join(bin_dir, os.path.basename(src))
        shutil.copy2(src, dest)
        os.chmod(dest, 0o755)
        installed.append(os.path.basename(src))

    print(f"Installed kiro-cli binaries: {', '.join(installed)}", file=sys.stderr)


def build_sandbox_env(home, meta_env=None, extra_env=None, host_env=None):
    """Build the isolated guest environment dict."""
    if host_env is None:
        host_env = os.environ
    env = {
        "HOME": home,
        "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
        "XDG_CONFIG_HOME": os.path.join(home, ".config"),
        "XDG_CACHE_HOME": os.path.join(home, ".cache"),
        "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
        "PATH": f"{home}/.local/bin:{DEFAULT_PATH}",
        "SSL_CERT_FILE": DEFAULT_CA_BUNDLE,
        "LANG": "C.UTF-8",
        "TERM": host_env.get("TERM") or "xterm-256color",
        "TOKIO_WORKER_THREADS": "4",
    }
    if meta_env:
        env.update(meta_env)
    if extra_env:
        env.update(extra_env)
    return env


def start_watcher(pid, mnt, run_dir, lock):
    """Detach the run's volume once pid, about to become elfuse, exits."""
    ready_r, ready_w = os.pipe()
    child = os.fork()
    if child:
        os.close(ready_w)
        os.waitpid(child, 0)
        ready = os.read(ready_r, 1)
        os.close(ready_r)
        if not ready:
            raise Error("run: the volume watcher did not start")
        return
    try:
        if os.fork():
            os._exit(0)
        os.setsid()
        os.chdir("/")
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        null = os.open(os.devnull, os.O_RDWR)
        for fd in range(3):
            os.dup2(null, fd)
        for fd in map(int, os.listdir("/dev/fd")):
            if fd > 2 and fd not in (lock, ready_w):
                with contextlib.suppress(OSError):
                    os.close(fd)
        exit_event = select.kevent(
            pid,
            filter=select.KQ_FILTER_PROC,
            flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
            fflags=select.KQ_NOTE_EXIT,
        )
        kq = select.kqueue()
        gone = kq.control([exit_event], 1, 0)
        with contextlib.suppress(OSError):
            os.write(ready_w, b"x")
        os.close(ready_w)
        if not gone:
            kq.control(None, 1, None)
        detach_cmd = ["hdiutil", "detach", "-quiet", mnt]
        while os.path.ismount(mnt) and subprocess.run(detach_cmd).returncode:
            time.sleep(1)
        shutil.rmtree(run_dir, ignore_errors=True)
    finally:
        os._exit(0)


def find_elfuse():
    """Return this checkout's build/elfuse if executable, else elfuse on PATH."""
    root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    built = os.path.join(root, "build", "elfuse")
    found = built if os.access(built, os.X_OK) else shutil.which("elfuse")
    if not found:
        raise Error("elfuse not found; run make elfuse")
    return found


def read_hdiutil_info():
    """Return the parsed output of hdiutil info -plist."""
    return plistlib.loads(output("hdiutil", "info", "-plist"))


def sandbox_attached_devices(hdiutil_info, sandbox_dir):
    """Return device entries attached from sandbox_dir."""
    prefix = os.path.join(sandbox_dir, "")
    devices = []
    for image in hdiutil_info.get("images", []):
        image_path = image.get("image-path", "")
        if image_path.startswith(prefix):
            dev = (image.get("system-entities") or [{}])[0].get("dev-entry")
            if dev is None:
                raise Error(f"{image_path} is still attaching or detaching")
            devices.append(dev)
    return devices


def parse_env_entry(entry):
    """Parse KEY=VALUE into (key, value), rejecting empty keys or missing '='."""
    if "=" not in entry:
        raise Error(f"invalid --env entry {entry!r}; expected KEY=VALUE")
    key, value = entry.split("=", 1)
    if not key:
        raise Error(f"invalid --env entry {entry!r}; empty variable name")
    return key, value


def parse_provision_args(argv):
    """Parse arguments for provision subcommand."""
    if not argv:
        raise Error("provision: missing sandbox name")
    name = validate_name(argv[0])
    i = 1
    image = DEFAULT_IMAGE
    kiro = False
    kiro_url = DEFAULT_KIRO_URL
    account = None
    share_host_kiro = False
    tools = True
    force = False
    while i < len(argv):
        arg = argv[i]
        if arg == "--image":
            if i + 1 >= len(argv):
                raise Error("provision: --image needs a value")
            image = argv[i + 1]
            i += 2
        elif arg == "--kiro":
            kiro = True
            i += 1
        elif arg == "--kiro-url":
            if i + 1 >= len(argv):
                raise Error("provision: --kiro-url needs a value")
            kiro_url = argv[i + 1]
            kiro = True
            i += 2
        elif arg == "--account":
            if i + 1 >= len(argv):
                raise Error("provision: --account needs a value")
            account = argv[i + 1]
            i += 2
        elif arg == "--share-host-kiro":
            share_host_kiro = True
            i += 1
        elif arg == "--no-tools":
            tools = False
            i += 1
        elif arg == "--force":
            force = True
            i += 1
        else:
            raise Error(f"provision: unknown option {arg}")
    return {
        "name": name,
        "image": image,
        "kiro": kiro,
        "kiro_url": kiro_url,
        "account": account,
        "share_host_kiro": share_host_kiro,
        "force": force,
        "tools": tools,
    }


def parse_run_args(argv):
    """Parse arguments for run subcommand."""
    if not argv:
        raise Error("run: missing sandbox name")
    name = validate_name(argv[0])
    i = 1
    workdir = None
    extra_env = {}
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            i += 1
            break
        if arg == "--workdir":
            if i + 1 >= len(argv):
                raise Error("run: --workdir needs a value")
            workdir = argv[i + 1]
            i += 2
        elif arg == "--env":
            if i + 1 >= len(argv):
                raise Error("run: --env needs a value")
            k, v = parse_env_entry(argv[i + 1])
            extra_env[k] = v
            i += 2
        elif arg.startswith("-"):
            raise Error(f"run: unknown option {arg}")
        else:
            break
    cmd = argv[i:]
    if not cmd:
        raise Error("run: missing command")
    return {
        "name": name,
        "workdir": workdir,
        "extra_env": extra_env,
        "cmd": cmd,
    }


def parse_login_args(argv):
    """Parse arguments for login subcommand."""
    if not argv:
        raise Error("login: missing sandbox name")
    name = validate_name(argv[0])
    i = 1
    account = None
    license_type = None
    region = None
    use_device_flow = True
    while i < len(argv):
        arg = argv[i]
        if arg == "--account":
            if i + 1 >= len(argv):
                raise Error("login: --account needs a value")
            account = argv[i + 1]
            i += 2
        elif arg == "--license":
            if i + 1 >= len(argv) or argv[i + 1] not in ("pro", "free"):
                raise Error("login: --license must be pro or free")
            license_type = argv[i + 1]
            i += 2
        elif arg == "--region":
            if i + 1 >= len(argv):
                raise Error("login: --region needs a value")
            region = argv[i + 1]
            i += 2
        elif arg == "--use-device-flow":
            use_device_flow = True
            i += 1
        elif arg == "--no-device-flow":
            use_device_flow = False
            i += 1
        else:
            raise Error(f"login: unknown option {arg}")
    return {
        "name": name,
        "account": account,
        "license": license_type,
        "region": region,
        "use_device_flow": use_device_flow,
    }


def parse_zed_config_args(argv):
    """Parse arguments for zed-config subcommand."""
    if not argv:
        raise Error("zed-config: missing sandbox name")
    name = validate_name(argv[0])
    i = 1
    agent_name = f"{name}-trust-all"
    default_mode = "default-ctx"
    trust_all_tools = True
    while i < len(argv):
        arg = argv[i]
        if arg == "--agent-name":
            if i + 1 >= len(argv):
                raise Error("zed-config: --agent-name needs a value")
            agent_name = argv[i + 1]
            i += 2
        elif arg == "--default-mode":
            if i + 1 >= len(argv):
                raise Error("zed-config: --default-mode needs a value")
            default_mode = argv[i + 1]
            i += 2
        elif arg == "--trust-all-tools":
            trust_all_tools = True
            i += 1
        elif arg == "--no-trust-all-tools":
            trust_all_tools = False
            i += 1
        else:
            raise Error(f"zed-config: unknown option {arg}")
    return {
        "name": name,
        "agent_name": agent_name,
        "default_mode": default_mode,
        "trust_all_tools": trust_all_tools,
    }


def build_zed_config(script_path, sandbox_name, agent_name, default_mode, trust_all_tools):
    """Return the Zed agent_servers entry dict for a sandbox."""
    args = ["run", sandbox_name, "kiro-cli", "acp"]
    if trust_all_tools:
        args.append("--trust-all-tools")
    return {
        agent_name: {
            "default_mode": default_mode,
            "type": "custom",
            "command": script_path,
            "args": args,
        }
    }


def blob(layout, digest):
    """Return the path of a blob in an OCI image layout."""
    return os.path.join(layout, "blobs", *digest.split(":", 1))


def cmd_provision(argv):
    """Provision a persistent sandbox with a sealed rootfs and isolated HOME."""
    opts = parse_provision_args(argv)
    name = opts["name"]
    store = open_store()
    share_store(store)
    sandbox_dir = os.path.join(store, name)
    dmg_path = os.path.join(sandbox_dir, "rootfs.dmg")
    meta_path = os.path.join(sandbox_dir, "sandbox.json")
    home_dir = os.path.join(sandbox_dir, "home")

    if os.path.exists(sandbox_dir):
        if not opts["force"]:
            raise Error(f"sandbox {name!r} already exists (pass --force to rebuild)")
        if sandbox_attached_devices(read_hdiutil_info(), sandbox_dir):
            raise Error(f"sandbox {name!r} is currently in use")

    print(f"Resolving {opts['image']} ({PLATFORM})", file=sys.stderr)
    digest = output("crane", "digest", "--platform", PLATFORM, opts["image"]).decode().strip()

    os.makedirs(sandbox_dir, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=f".provision-{name}-", dir=store)
    mnt = os.path.join(tmp, "mnt")
    layout = os.path.join(tmp, "layout")
    volume = os.path.join(tmp, "vol.sparseimage")
    sealed = os.path.join(tmp, "rootfs.dmg")
    os.makedirs(mnt)

    try:
        print(f"Downloading {opts['image']} -> {digest}", file=sys.stderr)
        flags = ["--platform", PLATFORM, "--format", "oci", "--annotate-ref"]
        source = f"{opts['image'].split('@', 1)[0]}@{digest}"
        tool("crane", "pull", *flags, source, layout, stdout=sys.stderr)

        desc = load_json(os.path.join(layout, "index.json"))["manifests"][0]
        ref_name = desc["annotations"]["org.opencontainers.image.ref.name"]

        print(f"Unpacking {opts['image']}", file=sys.stderr)
        fs = ["-fs", "Case-sensitive APFS", "-type", "SPARSE", "-size", VOLUME_SIZE]
        tool("hdiutil", "create", "-quiet", *fs, "-volname", f"elfuse-{name}", volume)
        tool(*ATTACH, "-mountpoint", mnt, volume)
        os.makedirs(os.path.join(mnt, ".fseventsd"), exist_ok=True)
        for marker in (".metadata_never_index", ".fseventsd/no_log"):
            open(os.path.join(mnt, marker), "w").close()

        rootfs = os.path.join(mnt, "rootfs")
        image_ref = f"{layout}:{ref_name}"
        try:
            unpack = subprocess.run(
                ["umoci", "raw", "unpack", "--rootless", "--image", image_ref, rootfs],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
        except FileNotFoundError:
            raise Error("umoci not found (brew install crane umoci)") from None
        if unpack.returncode:
            sys.stderr.write(unpack.stdout)
            raise Error(f"unpack {opts['image']} failed")

        fixup_rootfs(rootfs)
        ensure_ca_bundle(rootfs)
        ensure_tmp_dirs(rootfs)

        if opts["kiro"]:
            install_kiro(rootfs, opts["kiro_url"], tmp)
        if opts["tools"]:
            install_rootfs_tools(rootfs, tmp)

        print(f"Sealing sandbox {name} -> {dmg_path}", file=sys.stderr)
        detach(mnt)
        tool("hdiutil", "convert", "-quiet", "-format", "ULFO", "-o", sealed, volume)
        os.chmod(sealed, 0o400)
        os.replace(sealed, dmg_path)
    finally:
        detach(mnt)
        if not os.path.ismount(mnt):
            shutil.rmtree(tmp, ignore_errors=True)

    ensure_home_dirs(home_dir)
    if opts["share_host_kiro"]:
        result = link_host_kiro(home_dir)
        print(
            f"Shared host Kiro config (linked: {', '.join(result['linked']) or 'none'}; "
            f"copied: {', '.join(result['copied']) or 'none'})",
            file=sys.stderr,
        )
    meta = {
        "name": name,
        "base_image": opts["image"],
        "digest": digest,
        "account": opts["account"],
        "kiro_url": opts["kiro_url"] if opts["kiro"] else None,
        "share_host_kiro": opts["share_host_kiro"],
        "user": "0:0",
        "env": {},
    }
    tmp_meta = meta_path + ".tmp"
    with open(tmp_meta, "w") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
    os.replace(tmp_meta, meta_path)
    print(f"Provisioned sandbox {name!r} at {sandbox_dir}", file=sys.stderr)


def cmd_link_kiro(argv):
    """Link host Kiro config and context into an existing sandbox."""
    if not argv:
        raise Error("link-kiro: missing sandbox name")
    name = validate_name(argv[0])
    host_home = None
    i = 1
    while i < len(argv):
        if argv[i] == "--host-home":
            if i + 1 >= len(argv):
                raise Error("link-kiro: --host-home needs a value")
            host_home = argv[i + 1]
            i += 2
        else:
            raise Error(f"link-kiro: unknown option {argv[i]}")
    store = open_store()
    sandbox_dir = os.path.join(store, name)
    meta_path = os.path.join(sandbox_dir, "sandbox.json")
    home_dir = os.path.join(sandbox_dir, "home")
    if not os.path.isfile(meta_path):
        raise Error(f"sandbox {name!r} not found; run provision first")
    ensure_home_dirs(home_dir)
    result = link_host_kiro(home_dir, host_home=host_home)
    meta = load_json(meta_path)
    meta["share_host_kiro"] = True
    tmp_meta = meta_path + ".tmp"
    with open(tmp_meta, "w") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
    os.replace(tmp_meta, meta_path)
    print(
        f"Linked host Kiro config into {name!r} "
        f"(linked: {', '.join(result['linked']) or 'none'}; "
        f"copied: {', '.join(result['copied']) or 'none'})",
        file=sys.stderr,
    )


def install_linux_uv(bin_dir, version, work_dir):
    """Download the Linux uv matching version (or the latest) into bin_dir."""
    base = f"{UV_RELEASES}/download/{version}" if version else f"{UV_RELEASES}/latest/download"
    archive = os.path.join(work_dir, f"{UV_TARGET}.tar.gz")
    print(f"Downloading Linux uv {version or 'latest'}", file=sys.stderr)
    urllib.request.urlretrieve(f"{base}/{UV_TARGET}.tar.gz", archive)
    sums = os.path.join(work_dir, "uv.sha256")
    urllib.request.urlretrieve(f"{base}/{UV_TARGET}.tar.gz.sha256", sums)
    with open(sums) as f:
        want = f.read().split()[0]
    with open(archive, "rb") as f:
        got = hashlib.sha256(f.read()).hexdigest()
    if got != want:
        raise Error(f"uv archive checksum mismatch ({got} != {want})")
    os.makedirs(bin_dir, exist_ok=True)
    with tarfile.open(archive) as tf:
        for member in tf.getmembers():
            name = os.path.basename(member.name)
            if member.isfile() and name in ("uv", "uvx"):
                dest = os.path.join(bin_dir, name)
                with open(dest + ".tmp", "wb") as out:
                    shutil.copyfileobj(tf.extractfile(member), out)
                os.chmod(dest + ".tmp", 0o755)
                os.replace(dest + ".tmp", dest)


def host_version(pattern, *cmd):
    """Return the first group of pattern in the host command output, or None."""
    try:
        m = re.search(pattern, output(*cmd).decode())
    except Error:
        return None
    return m.group(1) if m else None


def fetch_verified(url, dest, sha256=None, sums_url=None, sums_name=None):
    """Download url to dest and check its SHA-256 from sha256 or a sums file."""
    urllib.request.urlretrieve(url, dest)
    if sha256 is None:
        with urllib.request.urlopen(sums_url) as r:
            lines = [l.split() for l in r.read().decode().splitlines() if l.strip()]
        sha256 = next(l[0] for l in lines if sums_name is None or l[-1].lstrip("*") == sums_name)
    with open(dest, "rb") as f:
        got = hashlib.sha256(f.read()).hexdigest()
    if got != sha256:
        raise Error(f"{os.path.basename(dest)} checksum mismatch ({got} != {sha256})")


def install_linux_gh(bin_dir, version, work_dir):
    """Download the Linux gh matching version (or the latest) into bin_dir."""
    if not version:
        with urllib.request.urlopen(GH_LATEST_API) as r:
            version = json.load(r)["tag_name"].lstrip("v")
    print(f"Downloading Linux gh {version}", file=sys.stderr)
    name = f"gh_{version}_linux_arm64"
    base = f"{GH_RELEASES}/download/v{version}"
    archive = os.path.join(work_dir, f"{name}.tar.gz")
    fetch_verified(
        f"{base}/{name}.tar.gz",
        archive,
        sums_url=f"{base}/gh_{version}_checksums.txt",
        sums_name=f"{name}.tar.gz",
    )
    os.makedirs(bin_dir, exist_ok=True)
    with tarfile.open(archive) as tf:
        member = tf.getmember(f"{name}/bin/gh")
        dest = os.path.join(bin_dir, "gh")
        with open(dest + ".tmp", "wb") as out:
            shutil.copyfileobj(tf.extractfile(member), out)
    os.chmod(dest + ".tmp", 0o755)
    os.replace(dest + ".tmp", dest)


def install_linux_kubectl(bin_dir, version, work_dir):
    """Download the Linux kubectl matching version (or stable) into bin_dir."""
    if not version:
        with urllib.request.urlopen(f"{K8S_RELEASES}/stable.txt") as r:
            version = r.read().decode().strip()
    print(f"Downloading Linux kubectl {version}", file=sys.stderr)
    url = f"{K8S_RELEASES}/{version}/bin/linux/arm64/kubectl"
    tmp = os.path.join(work_dir, "kubectl")
    with urllib.request.urlopen(url + ".sha256") as r:
        want = r.read().decode().split()[0]
    fetch_verified(url, tmp, sha256=want)
    os.makedirs(bin_dir, exist_ok=True)
    os.chmod(tmp, 0o755)
    shutil.copyfile(tmp, os.path.join(bin_dir, "kubectl.tmp"))
    os.chmod(os.path.join(bin_dir, "kubectl.tmp"), 0o755)
    os.replace(os.path.join(bin_dir, "kubectl.tmp"), os.path.join(bin_dir, "kubectl"))


def host_aws_version():
    """Return the host AWS CLI v2 version, or None if it is not installed."""
    return host_version(r"aws-cli/(2\.\d+\.\d+)", "aws", "--version")


def unpack_aws_cli(zip_path, rootfs):
    """Install the AWS CLI v2 bundle from zip_path into rootfs /usr/local.

    Lays it out as the bundled installer does: the self-contained dist tree
    under /usr/local/aws-cli and relative links in /usr/local/bin.
    """
    dest = resolve_in_root(rootfs, "/usr/local/aws-cli")
    bin_dir = resolve_in_root(rootfs, "/usr/local/bin")
    if os.path.lexists(dest):
        shutil.rmtree(dest)
    os.makedirs(bin_dir, exist_ok=True)
    prefix = "aws/dist/"
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if not info.filename.startswith(prefix) or info.filename == prefix:
                continue
            rel = os.path.normpath(info.filename[len(prefix):])
            if rel.startswith("..") or os.path.isabs(rel):
                raise Error(f"unsafe path {info.filename!r} in AWS CLI archive")
            target = os.path.join(dest, rel)
            mode = info.external_attr >> 16
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if stat.S_ISLNK(mode):
                os.symlink(zf.read(info).decode(), target)
                continue
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(target, stat.S_IMODE(mode) or 0o644)
    if not os.path.isfile(os.path.join(dest, "aws")):
        raise Error("AWS CLI archive has no aws/dist/aws")
    # Wrappers rather than the installer's symlinks: the bundle locates its
    # libraries from /proc/self/exe, which elfuse reports unresolved, so a
    # symlinked aws looks for libpython next to the link.
    for name in ("aws", "aws_completer"):
        link = os.path.join(bin_dir, name)
        if os.path.lexists(link):
            os.unlink(link)
        with open(link, "w") as f:
            f.write(f'#!/bin/sh\nexec /usr/local/aws-cli/{name} "$@"\n')
        os.chmod(link, 0o755)


def node_release_members(tf, prefix):
    """Yield the members of a Node.js archive to unpack, renamed below prefix.

    Keeps only NODE_TREES, and refuses a climbing name and a link that leaves
    the tree, since the archive comes off the network.
    """
    for m in tf.getmembers():
        if os.path.isabs(m.name) or ".." in m.name.split("/"):
            raise Error(f"unsafe path {m.name!r} in Node.js archive")
        parts = os.path.normpath(m.name).split(os.sep)
        if parts[0] != prefix or len(parts) < 2 or parts[1] not in NODE_TREES:
            continue
        rel = os.path.join(*parts[1:])
        if m.issym():
            target = os.path.normpath(os.path.join(os.path.dirname(rel), m.linkname))
            if os.path.isabs(m.linkname) or target.split(os.sep)[0] == "..":
                raise Error(f"unsafe link {m.name!r} -> {m.linkname!r} in Node.js archive")
        elif m.islnk():
            lparts = os.path.normpath(m.linkname).split(os.sep)
            if lparts[0] != prefix or ".." in lparts or len(lparts) < 2:
                raise Error(f"unsafe link {m.name!r} -> {m.linkname!r} in Node.js archive")
            m.linkname = os.path.join(*lparts[1:])
        elif not (m.isfile() or m.isdir()):
            continue
        m.name = rel
        yield m


def install_linux_node(rootfs, version, work_dir):
    """Install the Linux Node.js matching version (or the latest LTS) under /usr/local.

    nodejs.org's own layout for a system install: bin/node, npm and npx land in
    /usr/local/bin, npm under /usr/local/lib/node_modules. node is a real file
    there, not a link, so process.execPath and npm's prefix agree with it.
    """
    if not version:
        with urllib.request.urlopen(f"{NODE_DIST}/index.json") as r:
            version = next(e["version"] for e in json.load(r) if e.get("lts"))
    print(f"Downloading Linux Node.js {version}", file=sys.stderr)
    name = f"node-{version}-linux-arm64"
    archive = os.path.join(work_dir, f"{name}.tar.xz")
    fetch_verified(
        f"{NODE_DIST}/{version}/{name}.tar.xz",
        archive,
        sums_url=f"{NODE_DIST}/{version}/SHASUMS256.txt",
        sums_name=f"{name}.tar.xz",
    )
    dest = resolve_in_root(rootfs, "/usr/local")
    with tarfile.open(archive) as tf:
        tf.extractall(dest, members=list(node_release_members(tf, name)))


def install_aws_cli(rootfs, version, work_dir):
    """Download the Linux AWS CLI v2 matching version (or the latest)."""
    print(f"Downloading Linux AWS CLI {version or 'latest'}", file=sys.stderr)
    zip_path = os.path.join(work_dir, "awscli.zip")
    # AWS publishes a PGP signature for this bundle but no checksum; HTTPS is
    # the integrity check.
    urllib.request.urlretrieve(AWS_CLI_URL.format(suffix=f"-{version}" if version else ""), zip_path)
    unpack_aws_cli(zip_path, rootfs)


def rootfs_command(elfuse, rootfs, script, env=()):
    """Return the elfuse argv that runs script as root against rootfs."""
    command = [elfuse, "--sysroot", rootfs, "--user", "0:0", "--workdir", "/", "--clear-env"]
    for key, value in (
        ("PATH", DEFAULT_PATH),
        ("HOME", "/root"),
        ("LANG", "C.UTF-8"),
        ("SSL_CERT_FILE", DEFAULT_CA_BUNDLE),
        *env,
    ):
        command += ["--env", f"{key}={value}"]
    return command + ["--", "/bin/sh", "-c", script]


def apt_install_command(elfuse, rootfs, packages):
    """Return the elfuse argv that installs packages into rootfs with apt."""
    script = (
        "set -e; apt-get update -qq; "
        "apt-get install -y -qq --no-install-recommends " + " ".join(packages) + "; "
        "apt-get clean; rm -rf /var/lib/apt/lists/*"
    )
    return rootfs_command(elfuse, rootfs, script, [("DEBIAN_FRONTEND", "noninteractive")])


def uv_python_command(elfuse, rootfs, versions):
    """Return the elfuse argv that installs Pythons into rootfs with its uv.

    The interpreters go under UV_PYTHON_DIR and their python3.X links into
    /usr/local/bin. uv's cache is removed so it is not sealed into the rootfs.
    """
    script = (
        "set -e; uv python install --no-config " + " ".join(versions) + "; "
        "rm -rf /root/.cache/uv"
    )
    env = [("UV_PYTHON_INSTALL_DIR", UV_PYTHON_DIR), ("UV_PYTHON_BIN_DIR", "/usr/local/bin")]
    return rootfs_command(elfuse, rootfs, script, env)


def write_rootfs_gitconfig(rootfs):
    """Write the system gitconfig that trusts host-owned repositories."""
    path = resolve_in_root(rootfs, "/etc/gitconfig")
    with open(path, "w") as f:
        f.write(ROOTFS_GITCONFIG)
    os.chmod(path, 0o644)


def install_rootfs_tools(rootfs, work_dir):
    """Install the developer tools into an unsealed rootfs.

    git, Python, and a build toolchain come from the image's apt, run under
    elfuse against the rootfs; uv, gh, kubectl, the AWS CLI, and Node.js are
    Linux release binaries, uv at UV_VERSION and the rest matching the host's
    versions where the host has them.
    The rootfs's uv then installs UV_PYTHONS.
    """
    elfuse = find_elfuse()
    print(f"Installing {', '.join(APT_PACKAGES)} with apt", file=sys.stderr)
    if subprocess.run(apt_install_command(elfuse, rootfs, APT_PACKAGES)).returncode:
        raise Error("apt-get install failed in the rootfs")
    write_rootfs_gitconfig(rootfs)
    bin_dir = resolve_in_root(rootfs, "/usr/local/bin")
    install_linux_uv(bin_dir, UV_VERSION, work_dir)
    print(f"Installing Python {', '.join(UV_PYTHONS)} with uv", file=sys.stderr)
    if subprocess.run(uv_python_command(elfuse, rootfs, UV_PYTHONS)).returncode:
        raise Error("uv python install failed in the rootfs")
    install_linux_gh(bin_dir, host_version(r"gh version (\d+\.\d+\.\d+)", "gh", "--version"), work_dir)
    kube = host_version(r'"gitVersion": "(v\d+\.\d+\.\d+)"', "kubectl", "version", "--client", "-o", "json")
    install_linux_kubectl(bin_dir, kube, work_dir)
    install_aws_cli(rootfs, host_aws_version(), work_dir)
    install_linux_node(rootfs, host_version(r"(v\d+\.\d+\.\d+)", "node", "--version"), work_dir)


CRED_DIRS = {"--aws": ".aws", "--kube": ".kube"}
SSH_SYSTEM_CONFIG = "/etc/ssh/ssh_config"


def host_ssh_agent_env(meta, host_env=None):
    """Return the guest SSH_AUTH_SOCK when the sandbox forwards the host agent.

    Resolved on every run, because launchd names a new socket per login. The
    host spells it under /var, which the guest reads from the sysroot, so the
    guest gets the /private spelling it reaches on the host.
    """
    sock = (os.environ if host_env is None else host_env).get("SSH_AUTH_SOCK")
    if not meta.get("ssh_agent") or not sock:
        return {}
    return {"SSH_AUTH_SOCK": os.path.realpath(sock)}


def set_root_home(rootfs, home):
    """Give the guest root the sandbox HOME as its passwd home for one run.

    $HOME already names it, but OpenSSH and other getpwuid readers take the
    passwd entry, /root, so they missed HOME/.ssh. The edit lands in the run's
    shadow; the sealed rootfs keeps /root.
    """
    path = resolve_in_root(rootfs, "/etc/passwd")
    try:
        with open(path) as f:
            lines = f.read().split("\n")
    except FileNotFoundError:
        return
    for i, line in enumerate(lines):
        fields = line.split(":")
        if len(fields) == 7 and fields[2] == "0":
            fields[5] = home
            lines[i] = ":".join(fields)
    with open(path, "w") as f:
        f.write("\n".join(lines))


def sync_host_ssh(home, host_ssh):
    """Mirror host_ssh into HOME/.ssh as one link per entry, config aside.

    OpenSSH refuses a user config its uid does not own, and the guest's root
    sees every host file as the host user's, so config reaches the guest
    through prepend_host_ssh_config instead. Links this made for entries the host
    has since removed go; the guest's own files there stay.
    """
    dest = os.path.join(home, ".ssh")
    if os.path.islink(dest):
        os.unlink(dest)
    os.makedirs(dest, mode=0o700, exist_ok=True)
    names = set(os.listdir(host_ssh)) - {"config"}
    for name in os.listdir(dest):
        path = os.path.join(dest, name)
        target = os.readlink(path) if os.path.islink(path) else ""
        if target.startswith(host_ssh + "/") and name not in names:
            os.unlink(path)
    for name in sorted(names):
        path = os.path.join(dest, name)
        if not os.path.lexists(path):
            os.symlink(os.path.join(host_ssh, name), path)


def prepend_host_ssh_config(rootfs, host_ssh):
    """Put host_ssh/config at the top of the guest's system ssh config.

    OpenSSH checks the owner of a user config and of every Include, and the
    guest's root sees each host file as the host user's, so both are refused.
    The system config itself is read unchecked. Its first value wins, so the
    host settings come first. Written into the run's shadow from the current
    host file each run; the sealed rootfs keeps its own.
    """
    conf = os.path.join(host_ssh, "config")
    path = resolve_in_root(rootfs, SSH_SYSTEM_CONFIG)
    if not os.path.isfile(conf) or not os.path.isfile(path):
        return
    with open(conf) as f:
        host = f.read()
    with open(path) as f:
        system = f.read()
    with open(path, "w") as f:
        f.write(f"# From {conf}, prepended by elfuse-sandbox.py for this run\n")
        f.write(host.rstrip("\n") + "\n\n" + system)


def save_meta(meta_path, meta):
    """Replace sandbox.json with meta."""
    with open(meta_path + ".tmp", "w") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
    os.replace(meta_path + ".tmp", meta_path)


def cmd_link_creds(argv):
    """Share host credentials with a sandbox (opt-in).

    Symlinks host ~/.aws and ~/.kube into the sandbox HOME (read-write). With
    --ssh, each run sees the host ~/.ssh: its entries through links in
    HOME/.ssh and its config at the top of the system config. With --ssh-agent, each
    run forwards the host ssh-agent instead, so keys stay on the host.
    """
    if not argv:
        raise Error("link-creds: missing sandbox name")
    name = validate_name(argv[0])
    host_home = os.path.realpath(os.path.expanduser("~"))
    picked = []
    ssh_agent = None
    ssh = None
    i = 1
    while i < len(argv):
        if argv[i] in CRED_DIRS:
            picked.append(CRED_DIRS[argv[i]])
            i += 1
        elif argv[i] in ("--ssh", "--no-ssh"):
            ssh = argv[i] == "--ssh"
            i += 1
        elif argv[i] in ("--ssh-agent", "--no-ssh-agent"):
            ssh_agent = argv[i] == "--ssh-agent"
            i += 1
        elif argv[i] == "--host-home" and i + 1 < len(argv):
            host_home = os.path.realpath(argv[i + 1])
            i += 2
        else:
            raise Error(f"link-creds: unknown option {argv[i]}")
    if not picked and ssh_agent is None and ssh is None:
        picked = list(CRED_DIRS.values())
    sandbox_dir = os.path.join(open_store(), name)
    meta_path = os.path.join(sandbox_dir, "sandbox.json")
    if not os.path.isfile(meta_path):
        raise Error(f"sandbox {name!r} not found; run provision first")
    meta = load_json(meta_path)
    if ssh_agent is not None:
        meta["ssh_agent"] = ssh_agent
        state = "forwards" if ssh_agent else "no longer forwards"
        print(f"Sandbox {name!r} {state} the host ssh-agent", file=sys.stderr)
    if ssh is not None:
        host_ssh = os.path.join(host_home, ".ssh")
        home_dir = os.path.join(sandbox_dir, "home")
        if ssh:
            if not os.path.isdir(host_ssh):
                raise Error(f"{host_ssh} not found")
            meta["ssh_dir"] = host_ssh
            sync_host_ssh(home_dir, host_ssh)
            print(f"Sandbox {name!r} shares {host_ssh}", file=sys.stderr)
        else:
            meta.pop("ssh_dir", None)
            dest = os.path.join(home_dir, ".ssh")
            for entry in os.listdir(dest) if os.path.isdir(dest) else []:
                path = os.path.join(dest, entry)
                if os.path.islink(path) and os.readlink(path).startswith(host_ssh + "/"):
                    os.unlink(path)
            print(f"Sandbox {name!r} no longer shares {host_ssh}", file=sys.stderr)
    if ssh_agent is not None or ssh is not None:
        save_meta(meta_path, meta)
        if not picked:
            return
    home_dir = os.path.join(sandbox_dir, "home")
    ensure_home_dirs(home_dir)
    linked = []
    for rel in picked:
        src = os.path.join(host_home, rel)
        dest = os.path.join(home_dir, rel)
        if not os.path.isdir(src):
            print(f"link-creds: {src} not found, skipped", file=sys.stderr)
        elif os.path.isdir(dest) and not os.path.islink(dest) and os.listdir(dest):
            raise Error(f"{dest} is a non-empty directory; move it aside first")
        else:
            _replace_with_symlink(dest, src)
            linked.append(rel)
    print(f"Linked host {', '.join(linked) or 'nothing'} into {name!r}", file=sys.stderr)


def cmd_run(argv):
    """Run a command inside a sandbox with isolated HOME and ephemeral shadow.

    MUST write nothing to stdout before execv so ACP/JSON-RPC stdio is clean.
    """
    opts = parse_run_args(argv)
    name = opts["name"]
    elfuse = find_elfuse()
    store = open_store()
    lock = share_store(store)
    sandbox_dir = os.path.join(store, name)
    dmg_path = os.path.join(sandbox_dir, "rootfs.dmg")
    meta_path = os.path.join(sandbox_dir, "sandbox.json")
    home_dir = os.path.join(sandbox_dir, "home")

    if not os.path.isfile(dmg_path) or not os.path.isfile(meta_path):
        raise Error(f"sandbox {name!r} not found; run provision first")

    meta = load_json(meta_path)
    ensure_home_dirs(home_dir)

    run_dir = os.path.join(sandbox_dir, "run", str(os.getpid()))
    root = os.path.join(run_dir, "root")
    rootfs = os.path.join(root, "rootfs")
    if os.path.lexists(run_dir):
        raise Error(f"{run_dir} left from a killed run; remove it before retrying")
    os.makedirs(root)

    try:
        shadow = ["-noautofsck", "-shadow", os.path.join(run_dir, "shadow")]
        tool(*ATTACH, *shadow, "-mountpoint", root, dmg_path)
        if (meta.get("user") or "0:0") == "0:0":
            set_root_home(rootfs, home_dir)
        if meta.get("ssh_dir") and os.path.isdir(meta["ssh_dir"]):
            sync_host_ssh(home_dir, meta["ssh_dir"])
            prepend_host_ssh_config(rootfs, meta["ssh_dir"])
        env = build_sandbox_env(
            home_dir,
            meta_env=meta.get("env") or {},
            extra_env={**host_ssh_agent_env(meta), **opts["extra_env"]},
        )
        guest_argv = list(opts["cmd"])
        guest_argv[0] = find_command(
            guest_argv[0],
            env["PATH"],
            opts["workdir"],
            lambda p: is_guest_exec(rootfs, p) or is_home_exec(home_dir, p),
        )
        guest_argv = wrap_script(guest_argv, home_dir)
        start_watcher(os.getpid(), root, run_dir, lock)
    except BaseException:
        detach(root)
        if not os.path.ismount(root):
            shutil.rmtree(run_dir, ignore_errors=True)
        raise

    command = [elfuse, "--sysroot", rootfs, "--user", meta.get("user") or "0:0"]
    if opts["workdir"]:
        command += ["--workdir", opts["workdir"]]
    command += ["--clear-env"]
    for key, value in env.items():
        command += ["--env", f"{key}={value}"]
    try:
        os.execv(elfuse, command + ["--"] + guest_argv)
    except OSError as e:
        raise Error(f"cannot run {elfuse}: {e.strerror}") from None


def cmd_login(argv):
    """Run kiro-cli login inside a sandbox."""
    opts = parse_login_args(argv)
    store = open_store()
    sandbox_dir = os.path.join(store, opts["name"])
    meta_path = os.path.join(sandbox_dir, "sandbox.json")
    if not os.path.isfile(meta_path):
        raise Error(f"sandbox {opts['name']!r} not found; run provision first")
    meta = load_json(meta_path)
    account = opts["account"] or meta.get("account")

    login_cmd = ["kiro-cli", "login"]
    if opts["use_device_flow"]:
        login_cmd.append("--use-device-flow")
    if opts["license"]:
        login_cmd += ["--license", opts["license"]]
    if account:
        login_cmd += ["--identity-provider", account]
    if opts["region"]:
        login_cmd += ["--region", opts["region"]]

    cmd_run([opts["name"], "--"] + login_cmd)


def cmd_list():
    """List provisioned sandboxes."""
    store = store_root()
    rows = [("NAME", "BASE_IMAGE", "ACCOUNT", "SIZE")]
    if os.path.isfile(os.path.join(store, STORE_MARKER)):
        share_store(store)
        for meta_path in sorted(glob.glob(os.path.join(store, "*", "sandbox.json"))):
            sandbox_dir = os.path.dirname(meta_path)
            dmg_path = os.path.join(sandbox_dir, "rootfs.dmg")
            meta = load_json(meta_path)
            size = (
                f"{os.path.getsize(dmg_path) / 2**20:.1f} MiB"
                if os.path.isfile(dmg_path)
                else "missing"
            )
            rows.append(
                (
                    meta.get("name") or os.path.basename(sandbox_dir),
                    meta.get("base_image") or "-",
                    meta.get("account") or "-",
                    size,
                )
            )
    widths = [max(map(len, col)) for col in zip(*rows)]
    for row in rows:
        print("  ".join(f"{cell:{width}}" for cell, width in zip(row, widths)).rstrip())


def cmd_remove(argv):
    """Remove a provisioned sandbox if it is not currently in use."""
    if len(argv) != 1:
        raise Error("remove: expected sandbox name")
    name = validate_name(argv[0])
    store = open_store()
    sandbox_dir = os.path.join(store, name)
    if not os.path.exists(sandbox_dir):
        raise Error(f"sandbox {name!r} not found")
    lock = os.open(os.path.join(store, STORE_MARKER), os.O_RDONLY)
    for _ in range(WATCHER_DETACH_SECONDS * 5):
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            time.sleep(0.2)
    else:
        raise Error(f"{store} is in use; cannot remove {name!r}")
    devices = sandbox_attached_devices(read_hdiutil_info(), sandbox_dir)
    if devices:
        raise Error(f"sandbox {name!r} is still attached ({' '.join(devices)})")
    dmg_path = os.path.join(sandbox_dir, "rootfs.dmg")
    if os.path.isfile(dmg_path):
        os.chmod(dmg_path, 0o600)
    shutil.rmtree(sandbox_dir)
    print(f"Removed sandbox {name!r}", file=sys.stderr)


def cmd_zed_config(argv):
    """Print the Zed agent_servers JSON snippet for a sandbox."""
    opts = parse_zed_config_args(argv)
    script_path = os.path.realpath(__file__)
    cfg = build_zed_config(
        script_path,
        opts["name"],
        opts["agent_name"],
        opts["default_mode"],
        opts["trust_all_tools"],
    )
    print(json.dumps(cfg, indent=2))


def main(argv):
    """Dispatch the command in argv and return the exit status."""
    command = argv[0] if argv else ""
    try:
        if command == "provision":
            cmd_provision(argv[1:])
        elif command == "link-kiro":
            cmd_link_kiro(argv[1:])
        elif command == "link-creds":
            cmd_link_creds(argv[1:])
        elif command == "run":
            cmd_run(argv[1:])
        elif command == "login":
            cmd_login(argv[1:])
        elif command == "list" and len(argv) == 1:
            cmd_list()
        elif command == "remove":
            cmd_remove(argv[1:])
        elif command == "zed-config":
            cmd_zed_config(argv[1:])
        else:
            print(USAGE, file=sys.stderr)
            return 2
    except (Error, OSError) as e:
        print(f"elfuse-sandbox: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
