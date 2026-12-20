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
ROOTFS_PYTHON = "3.12"  # Ubuntu 24.04's python3
PBS_LATEST_API = "https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest"
GH_RELEASES = "https://github.com/cli/cli/releases"
GH_LATEST_API = "https://api.github.com/repos/cli/cli/releases/latest"
K8S_RELEASES = "https://dl.k8s.io/release"
GIT_STRIP = ("perl", "libperl", "liberror-perl", "git-man", "libgdbm")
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
       elfuse-sandbox.py link-creds NAME [--aws] [--kube] [--host-home DIR]
       elfuse-sandbox.py link-tools NAME [--no-git] [--no-python] [--no-gh] [--no-kubectl]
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
            install_python(rootfs, ROOTFS_PYTHON, tmp)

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
    if opts["tools"]:
        try:
            install_tools(name, store, ("--no-python",))
        except Error as e:
            raise Error(f"{e}; sandbox is provisioned, rerun link-tools {name} after fixing") from None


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


GIT_WRAPPER = """\
#!/bin/sh
# Linux git unpacked by elfuse-sandbox.py link-tools.
P="$HOME/.local/opt/git"
export LD_LIBRARY_PATH="$P/usr/lib/aarch64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GIT_EXEC_PATH="$P/usr/lib/git-core"
export GIT_TEMPLATE_DIR="$P/usr/share/git-core/templates"
# Host files belong to the host uid, not the guest user.
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*'
exec "$P/usr/bin/git" "$@"
"""

# Runs in the guest: downloads git and its libraries with apt, unpacks them
# into $HOME/.local/opt/git, and skips the perl-based extras.
GIT_INSTALL_SH = """\
set -eu
P="$HOME/.local/opt/git"
W=$(mktemp -d)
apt-get update -qq
apt-get install -y -qq --download-only --no-install-recommends \\
    -o Dir::Cache::archives="$W" git
rm -rf "$P"
mkdir -p "$P"
for d in "$W"/*.deb; do
    case "${d##*/}" in
    %s) continue ;;
    esac
    dpkg -x "$d" "$P"
done
rm -rf "$W"
"""


def host_uv_version():
    """Return the host uv version, or None if uv is not installed."""
    try:
        out = output("uv", "--version").decode()
    except Error:
        return None
    m = re.match(r"uv (\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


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


def install_python(rootfs, minor, work_dir):
    """Install a Linux python-build-standalone CPython into rootfs/usr/local."""
    print(f"Downloading Linux Python {minor}", file=sys.stderr)
    with urllib.request.urlopen(PBS_LATEST_API) as r:
        assets = {a["name"]: a["browser_download_url"] for a in json.load(r)["assets"]}
    pattern = re.compile(
        rf"^cpython-({re.escape(minor)}\.\d+)\+\d+-aarch64-unknown-linux-gnu-install_only\.tar\.gz$"
    )
    found = [(tuple(map(int, m.group(1).split("."))), n) for n in assets if (m := pattern.match(n))]
    if not found:
        raise Error(f"no python-build-standalone build for Python {minor}")
    asset = max(found)[1]
    archive = os.path.join(work_dir, asset)
    fetch_verified(assets[asset], archive, sums_url=assets["SHA256SUMS"], sums_name=asset)
    dest = resolve_in_root(rootfs, "/usr/local")
    extract_kw = {"filter": "tar"} if hasattr(tarfile, "tar_filter") else {}
    with tarfile.open(archive) as tf:
        for member in tf.getmembers():
            rel = member.name.split("/", 1)
            if rel[0] != "python" or len(rel) < 2 or not rel[1]:
                continue
            member.name = rel[1]
            tf.extract(member, dest, **extract_kw)
    link = os.path.join(dest, "bin", "python")
    if not os.path.lexists(link):
        os.symlink("python3", link)


def run_in_sandbox(name, *cmd):
    """Run cmd inside sandbox name and raise Error if it fails."""
    script = os.path.realpath(__file__)
    if subprocess.run([sys.executable, script, "run", name, "--", *cmd]).returncode:
        raise Error(f"link-tools: {' '.join(cmd[:3])} failed in sandbox {name!r}")


def install_tools(name, store, flags=()):
    """Install Linux uv, git, Python, gh, and kubectl into the sandbox HOME."""
    sandbox_dir = os.path.join(store, name)
    if not os.path.isfile(os.path.join(sandbox_dir, "sandbox.json")):
        raise Error(f"sandbox {name!r} not found; run provision first")
    home_dir = os.path.join(sandbox_dir, "home")
    ensure_home_dirs(home_dir)
    bin_dir = os.path.join(home_dir, ".local", "bin")

    with tempfile.TemporaryDirectory(prefix=".link-tools-", dir=store) as work:
        install_linux_uv(bin_dir, host_uv_version(), work)
        if "--no-gh" not in flags:
            gh = host_version(r"gh version (\d+\.\d+\.\d+)", "gh", "--version")
            install_linux_gh(bin_dir, gh, work)
        if "--no-kubectl" not in flags:
            kube = host_version(r'"gitVersion": "(v\d+\.\d+\.\d+)"', "kubectl", "version", "--client", "-o", "json")
            install_linux_kubectl(bin_dir, kube, work)

    if "--no-git" not in flags:
        print("Installing Linux git (apt, unpacked into HOME)", file=sys.stderr)
        strip = "|".join(f"{p}*" for p in GIT_STRIP)
        run_in_sandbox(name, "sh", "-c", GIT_INSTALL_SH % strip)
        wrapper = os.path.join(bin_dir, "git")
        with open(wrapper, "w") as f:
            f.write(GIT_WRAPPER)
        os.chmod(wrapper, 0o755)

    if "--no-python" not in flags:
        version = f"{sys.version_info.major}.{sys.version_info.minor}"
        print(f"Installing Linux Python {version} with uv", file=sys.stderr)
        run_in_sandbox(name, "uv", "python", "install", version)
        link = (
            f'p=$(uv python find {version}) && ln -sf "$p" "$HOME/.local/bin/python3" '
            '&& ln -sf python3 "$HOME/.local/bin/python"'
        )
        run_in_sandbox(name, "sh", "-c", link)
    print(f"Linked host tool versions into {name!r}", file=sys.stderr)


def cmd_link_tools(argv):
    """Install Linux uv, git, Python, gh, and kubectl into an existing sandbox."""
    if not argv:
        raise Error("link-tools: missing sandbox name")
    name = validate_name(argv[0])
    flags = set(argv[1:])
    known = {"--no-git", "--no-python", "--no-gh", "--no-kubectl"}
    if flags - known:
        raise Error(f"link-tools: unknown option {sorted(flags - known)[0]}")
    install_tools(name, open_store(), flags)


CRED_DIRS = {"--aws": ".aws", "--kube": ".kube"}


def cmd_link_creds(argv):
    """Symlink host ~/.aws and ~/.kube into a sandbox HOME (opt-in, read-write)."""
    if not argv:
        raise Error("link-creds: missing sandbox name")
    name = validate_name(argv[0])
    host_home = os.path.realpath(os.path.expanduser("~"))
    picked = []
    i = 1
    while i < len(argv):
        if argv[i] in CRED_DIRS:
            picked.append(CRED_DIRS[argv[i]])
            i += 1
        elif argv[i] == "--host-home" and i + 1 < len(argv):
            host_home = os.path.realpath(argv[i + 1])
            i += 2
        else:
            raise Error(f"link-creds: unknown option {argv[i]}")
    picked = picked or list(CRED_DIRS.values())
    sandbox_dir = os.path.join(open_store(), name)
    if not os.path.isfile(os.path.join(sandbox_dir, "sandbox.json")):
        raise Error(f"sandbox {name!r} not found; run provision first")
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
        env = build_sandbox_env(
            home_dir,
            meta_env=meta.get("env") or {},
            extra_env=opts["extra_env"],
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
        elif command == "link-tools":
            cmd_link_tools(argv[1:])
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
