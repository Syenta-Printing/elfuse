#!/usr/bin/env python3
"""Unit tests for scripts/elfuse-sandbox.py that need no OCI image or VM."""

import importlib.util
import json
import os
import stat
import tarfile
import tempfile
import unittest
import zipfile

SCRIPT = os.path.join(os.path.dirname(__file__), "elfuse-sandbox.py")
SPEC = importlib.util.spec_from_file_location("elfuse_sandbox", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestElfuseSandbox(unittest.TestCase):
    def test_validate_name(self):
        self.assertEqual(MOD.validate_name("kiro-lab"), "kiro-lab")
        self.assertEqual(MOD.validate_name("dev_1.0"), "dev_1.0")
        for bad in ("", "../etc", "/abs", "a/b", ".hidden"):
            with self.assertRaises(MOD.Error):
                MOD.validate_name(bad)

    def test_parse_provision_args(self):
        opts = MOD.parse_provision_args(
            ["kiro-lab", "--kiro", "--account", "lab@syenta.com.au"]
        )
        self.assertEqual(opts["name"], "kiro-lab")
        self.assertEqual(opts["image"], MOD.DEFAULT_IMAGE)
        self.assertTrue(opts["kiro"])
        self.assertEqual(opts["account"], "lab@syenta.com.au")
        self.assertFalse(opts["force"])
        self.assertTrue(opts["tools"])
        self.assertFalse(MOD.parse_provision_args(["x", "--no-tools"])["tools"])

        opts2 = MOD.parse_provision_args(
            ["custom", "--image", "debian:bookworm-slim", "--kiro-url", "https://example/k.zip", "--share-host-kiro", "--force"]
        )
        self.assertEqual(opts2["image"], "debian:bookworm-slim")
        self.assertTrue(opts2["kiro"])
        self.assertEqual(opts2["kiro_url"], "https://example/k.zip")
        self.assertTrue(opts2["share_host_kiro"])
        self.assertTrue(opts2["force"])

        for bad in ([], ["x", "--image"], ["x", "--bogus"]):
            with self.assertRaises(MOD.Error):
                MOD.parse_provision_args(bad)

    def test_parse_run_args(self):
        opts = MOD.parse_run_args(
            ["kiro-lab", "--workdir", "/work", "--env", "FOO=bar", "--", "kiro-cli", "acp", "--trust-all-tools"]
        )
        self.assertEqual(opts["name"], "kiro-lab")
        self.assertEqual(opts["workdir"], "/work")
        self.assertEqual(opts["extra_env"], {"FOO": "bar"})
        self.assertEqual(opts["cmd"], ["kiro-cli", "acp", "--trust-all-tools"])

        opts2 = MOD.parse_run_args(["kiro-lab", "kiro-cli", "--version"])
        self.assertIsNone(opts2["workdir"])
        self.assertEqual(opts2["cmd"], ["kiro-cli", "--version"])

        for bad in ([], ["kiro-lab"], ["kiro-lab", "--env", "NOEQUALS", "cmd"], ["kiro-lab", "--env", "=val", "cmd"]):
            with self.assertRaises(MOD.Error):
                MOD.parse_run_args(bad)

    def test_parse_login_args(self):
        opts = MOD.parse_login_args(
            ["kiro-lab", "--account", "lab@syenta.com.au", "--license", "pro", "--region", "ap-southeast-2"]
        )
        self.assertEqual(opts["name"], "kiro-lab")
        self.assertEqual(opts["account"], "lab@syenta.com.au")
        self.assertEqual(opts["license"], "pro")
        self.assertEqual(opts["region"], "ap-southeast-2")
        self.assertTrue(opts["use_device_flow"])

        with self.assertRaises(MOD.Error):
            MOD.parse_login_args(["kiro-lab", "--license", "enterprise"])

    def test_build_sandbox_env(self):
        env = MOD.build_sandbox_env(
            "/sandbox/home",
            meta_env={"A": "1", "TERM": "meta-term"},
            extra_env={"A": "2", "B": "3"},
            host_env={"TERM": "host-term", "AWS_SECRET_ACCESS_KEY": "should-not-leak"},
        )
        self.assertEqual(env["HOME"], "/sandbox/home")
        self.assertEqual(env["XDG_DATA_HOME"], "/sandbox/home/.local/share")
        self.assertEqual(env["XDG_CONFIG_HOME"], "/sandbox/home/.config")
        self.assertEqual(env["XDG_CACHE_HOME"], "/sandbox/home/.cache")
        self.assertEqual(env["XDG_STATE_HOME"], "/sandbox/home/.local/state")
        self.assertEqual(env["SSL_CERT_FILE"], MOD.DEFAULT_CA_BUNDLE)
        self.assertEqual(env["TOKIO_WORKER_THREADS"], "4")
        self.assertEqual(env["PATH"], "/sandbox/home/.local/bin:" + MOD.DEFAULT_PATH)
        self.assertEqual(env["A"], "2")
        self.assertEqual(env["B"], "3")
        self.assertEqual(env["TERM"], "meta-term")
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)

    def test_wrap_script_runs_home_scripts_through_sh(self):
        with tempfile.TemporaryDirectory() as home:
            script = os.path.join(home, "git")
            elf = os.path.join(home, "uv")
            for path, head in ((script, b"#!/bin/sh\n"), (elf, b"\x7fELF")):
                with open(path, "wb") as f:
                    f.write(head)
                os.chmod(path, 0o755)
            self.assertEqual(MOD.wrap_script([script, "-v"], home), ["/bin/sh", script, "-v"])
            self.assertEqual(MOD.wrap_script([elf, "-v"], home), [elf, "-v"])
            self.assertEqual(MOD.wrap_script(["/bin/ls"], home), ["/bin/ls"])

    def test_unpack_aws_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = os.path.join(tmp, "awscli.zip")
            with zipfile.ZipFile(zip_path, "w") as zf:
                for name, mode, data in (
                    ("aws/install", 0o755, b"#!/bin/sh\n"),
                    ("aws/dist/aws", 0o755, b"\x7fELF"),
                    ("aws/dist/aws_completer", 0o755, b"\x7fELF"),
                    ("aws/dist/lib/x.so", 0o644, b"so"),
                ):
                    info = zipfile.ZipInfo(name)
                    info.external_attr = (stat.S_IFREG | mode) << 16
                    zf.writestr(info, data)
            rootfs = os.path.join(tmp, "rootfs")
            os.makedirs(os.path.join(rootfs, "usr", "local"))
            MOD.unpack_aws_cli(zip_path, rootfs)
            dist = os.path.join(rootfs, "usr", "local", "aws-cli")
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(dist, "aws")).st_mode), 0o755)
            self.assertTrue(os.path.isfile(os.path.join(dist, "lib", "x.so")))
            self.assertFalse(os.path.exists(os.path.join(dist, "install")))
            wrapper = os.path.join(rootfs, "usr", "local", "bin", "aws")
            self.assertFalse(os.path.islink(wrapper))
            with open(wrapper) as f:
                self.assertIn("exec /usr/local/aws-cli/aws ", f.read())

            bad = os.path.join(tmp, "bad.zip")
            with zipfile.ZipFile(bad, "w") as zf:
                zf.writestr("aws/dist/../../escape", b"x")
            with self.assertRaises(MOD.Error):
                MOD.unpack_aws_cli(bad, rootfs)

    def test_apt_install_command(self):
        argv = MOD.apt_install_command("/e/elfuse", "/r", ("git", "python3"))
        self.assertEqual(argv[:5], ["/e/elfuse", "--sysroot", "/r", "--user", "0:0"])
        self.assertIn("DEBIAN_FRONTEND=noninteractive", argv)
        self.assertIn("--clear-env", argv)
        self.assertEqual(argv[-4:-1], ["--", "/bin/sh", "-c"])
        self.assertIn("--no-install-recommends git python3;", argv[-1])

    def test_uv_python_command(self):
        argv = MOD.uv_python_command("/e/elfuse", "/r", ("3.14",))
        self.assertEqual(argv[:5], ["/e/elfuse", "--sysroot", "/r", "--user", "0:0"])
        self.assertIn(f"UV_PYTHON_INSTALL_DIR={MOD.UV_PYTHON_DIR}", argv)
        self.assertIn("UV_PYTHON_BIN_DIR=/usr/local/bin", argv)
        self.assertIn(f"SSL_CERT_FILE={MOD.DEFAULT_CA_BUNDLE}", argv)
        self.assertIn("uv python install --no-config 3.14;", argv[-1])

    def test_host_ssh_agent_env(self):
        sock = {"SSH_AUTH_SOCK": "/var/run/com.apple.launchd.X/Listeners"}
        self.assertEqual(MOD.host_ssh_agent_env({}, sock), {})
        self.assertEqual(MOD.host_ssh_agent_env({"ssh_agent": True}, {}), {})
        got = MOD.host_ssh_agent_env({"ssh_agent": True}, sock)
        self.assertEqual(got, {"SSH_AUTH_SOCK": os.path.realpath(sock["SSH_AUTH_SOCK"])})
        self.assertTrue(got["SSH_AUTH_SOCK"].startswith("/private/var/"))

    def test_set_root_home(self):
        with tempfile.TemporaryDirectory() as rootfs:
            os.makedirs(os.path.join(rootfs, "etc"))
            path = os.path.join(rootfs, "etc", "passwd")
            with open(path, "w") as f:
                f.write("root:x:0:0:root:/root:/bin/bash\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n")
            MOD.set_root_home(rootfs, "/h/home")
            with open(path) as f:
                self.assertEqual(f.read(), "root:x:0:0:root:/h/home:/bin/bash\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n")

    def test_sync_host_ssh(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = os.path.join(tmp, "host-ssh")
            home = os.path.join(tmp, "home")
            os.makedirs(host)
            os.makedirs(home)
            for name in ("config", "id_ed25519", "known_hosts", "gone"):
                open(os.path.join(host, name), "w").close()
            os.symlink(host, os.path.join(home, ".ssh"))
            MOD.sync_host_ssh(home, host)
            dest = os.path.join(home, ".ssh")
            self.assertFalse(os.path.islink(dest))
            self.assertEqual(sorted(os.listdir(dest)), ["gone", "id_ed25519", "known_hosts"])
            self.assertEqual(os.readlink(os.path.join(dest, "id_ed25519")), os.path.join(host, "id_ed25519"))
            os.unlink(os.path.join(host, "gone"))
            open(os.path.join(dest, "own"), "w").close()
            MOD.sync_host_ssh(home, host)
            self.assertEqual(sorted(os.listdir(dest)), ["id_ed25519", "known_hosts", "own"])

    def test_prepend_host_ssh_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = os.path.join(tmp, "host-ssh")
            os.makedirs(host)
            os.makedirs(os.path.join(tmp, "rootfs", "etc", "ssh"))
            with open(os.path.join(host, "config"), "w") as f:
                f.write("Host gh\n  IdentityFile ~/.ssh/k\n")
            system = os.path.join(tmp, "rootfs", "etc", "ssh", "ssh_config")
            with open(system, "w") as f:
                f.write("Include /etc/ssh/ssh_config.d/*.conf\n")
            MOD.prepend_host_ssh_config(os.path.join(tmp, "rootfs"), host)
            with open(system) as f:
                text = f.read()
            self.assertLess(text.index("Host gh"), text.index("Include /etc/ssh"))

    def test_node_release_members(self):
        import io
        def archive(entries):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:xz") as tf:
                for name, kind, extra in entries:
                    info = tarfile.TarInfo(name)
                    if kind == "dir":
                        info.type = tarfile.DIRTYPE
                        tf.addfile(info)
                    elif kind == "sym":
                        info.type = tarfile.SYMTYPE
                        info.linkname = extra
                        tf.addfile(info)
                    else:
                        data = extra.encode()
                        info.size = len(data)
                        tf.addfile(info, io.BytesIO(data))
            buf.seek(0)
            return tarfile.open(fileobj=buf, mode="r:xz")

        good = archive([
            ("node-v1-linux-arm64", "dir", None),
            ("node-v1-linux-arm64/README.md", "file", "x"),
            ("node-v1-linux-arm64/bin/node", "file", "elf"),
            ("node-v1-linux-arm64/bin/npm", "sym", "../lib/node_modules/npm/bin/npm-cli.js"),
            ("node-v1-linux-arm64/lib/node_modules/npm/bin/npm-cli.js", "file", "js"),
        ])
        names = sorted(m.name for m in MOD.node_release_members(good, "node-v1-linux-arm64"))
        self.assertEqual(names, ["bin/node", "bin/npm", "lib/node_modules/npm/bin/npm-cli.js"])
        for bad in (
            [("node-v1-linux-arm64/bin/../../etc/passwd", "file", "x")],
            [("node-v1-linux-arm64/bin/evil", "sym", "../../../etc/shadow")],
            [("node-v1-linux-arm64/bin/evil", "sym", "/etc/shadow")],
        ):
            with self.assertRaises(MOD.Error):
                list(MOD.node_release_members(archive(bad), "node-v1-linux-arm64"))
        with tempfile.TemporaryDirectory() as dest:
            tf = archive([
                ("node-v1-linux-arm64/bin/node", "file", "elf"),
                ("node-v1-linux-arm64/bin/npm", "sym", "../lib/node_modules/npm/bin/npm-cli.js"),
                ("node-v1-linux-arm64/lib/node_modules/npm/bin/npm-cli.js", "file", "js"),
            ])
            tf.extractall(dest, members=list(MOD.node_release_members(tf, "node-v1-linux-arm64")))
            with open(os.path.join(dest, "bin", "npm")) as f:
                self.assertEqual(f.read(), "js")

    def test_write_rootfs_gitconfig(self):
        with tempfile.TemporaryDirectory() as rootfs:
            os.makedirs(os.path.join(rootfs, "etc"))
            MOD.write_rootfs_gitconfig(rootfs)
            with open(os.path.join(rootfs, "etc", "gitconfig")) as f:
                self.assertIn("directory = *", f.read())

    def test_find_command(self):
        seen = {"/usr/local/bin/kiro-cli", "/work/bin/tool"}
        is_exec = lambda p: p in seen
        self.assertEqual(
            MOD.find_command("kiro-cli", "/usr/bin:/usr/local/bin", None, is_exec),
            "/usr/local/bin/kiro-cli",
        )
        self.assertEqual(
            MOD.find_command("./bin/tool", "/usr/bin", "/work", is_exec),
            "/work/bin/tool",
        )
        with self.assertRaises(MOD.Error):
            MOD.find_command("missing", "/usr/bin:/bin", None, is_exec)

    def test_store_validation(self):
        with tempfile.TemporaryDirectory() as td:
            old = os.environ.get("ELFUSE_SANDBOX_STORE")
            try:
                os.environ["ELFUSE_SANDBOX_STORE"] = td
                store = MOD.open_store()
                self.assertEqual(store, os.path.realpath(td))
                self.assertTrue(os.path.isfile(os.path.join(store, MOD.STORE_MARKER)))
                # Non-empty directory without marker is refused.
                bad_dir = os.path.join(td, "not-a-store")
                os.makedirs(bad_dir)
                open(os.path.join(bad_dir, "keep.txt"), "w").close()
                os.environ["ELFUSE_SANDBOX_STORE"] = bad_dir
                with self.assertRaises(MOD.Error):
                    MOD.open_store()
            finally:
                if old is None:
                    os.environ.pop("ELFUSE_SANDBOX_STORE", None)
                else:
                    os.environ["ELFUSE_SANDBOX_STORE"] = old

    def test_zed_config(self):
        cfg = MOD.build_zed_config(
            "/path/to/elfuse-sandbox.py",
            "kiro-lab",
            "kiro-lab-trust-all",
            "default-ctx",
            True,
        )
        self.assertEqual(
            cfg,
            {
                "kiro-lab-trust-all": {
                    "default_mode": "default-ctx",
                    "type": "custom",
                    "command": "/path/to/elfuse-sandbox.py",
                    "args": ["run", "kiro-lab", "kiro-cli", "acp", "--trust-all-tools"],
                }
            },
        )
        # Ensure JSON round-trip.
        self.assertEqual(json.loads(json.dumps(cfg)), cfg)

    def test_sandbox_attached_devices(self):
        info = {
            "images": [
                {
                    "image-path": "/store/kiro-lab/rootfs.dmg",
                    "system-entities": [{"dev-entry": "/dev/disk4"}],
                },
                {
                    "image-path": "/store/other/rootfs.dmg",
                    "system-entities": [{"dev-entry": "/dev/disk5"}],
                },
            ]
        }
        self.assertEqual(MOD.sandbox_attached_devices(info, "/store/kiro-lab"), ["/dev/disk4"])
        self.assertEqual(MOD.sandbox_attached_devices(info, "/store/missing"), [])

    def test_link_host_kiro(self):
        with tempfile.TemporaryDirectory() as td:
            host_home = os.path.join(td, "host")
            sandbox_home = os.path.join(td, "sandbox")
            for sub in (".kiro/agents", ".kiro/steering", ".kiro/skills", ".kiro/settings", ".claude/hooks", ".kiro/identities"):
                os.makedirs(os.path.join(host_home, sub))
            with open(os.path.join(host_home, ".kiro/agents/default-ctx.json"), "w") as f:
                f.write("{}")
            with open(os.path.join(host_home, ".kiro/settings/cli.json"), "w") as f:
                f.write('{"chat.defaultAgent":"default-ctx"}')
            with open(os.path.join(host_home, ".kiro/settings/mcp.json"), "w") as f:
                f.write('{"mcpServers":{}}')
            with open(os.path.join(host_home, ".claude/hooks/context-files.sh"), "w") as f:
                f.write("#!/bin/sh\n")

            MOD.ensure_home_dirs(sandbox_home)
            result = MOD.link_host_kiro(sandbox_home, host_home=host_home)
            self.assertEqual(
                set(result["linked"]),
                {".kiro/agents", ".kiro/steering", ".kiro/skills", ".claude/hooks"},
            )
            self.assertEqual(
                set(result["copied"]),
                {".kiro/settings/cli.json", ".kiro/settings/mcp.json"},
            )
            for rel in result["linked"]:
                dest = os.path.join(sandbox_home, rel)
                self.assertTrue(os.path.islink(dest))
                self.assertEqual(os.readlink(dest), os.path.join(os.path.realpath(host_home), rel))
            # Settings are copied (not symlinked) to avoid lockfile contention;
            # agentEngine defaults to v3 and root warning is silenced.
            cli_dest = os.path.join(sandbox_home, ".kiro/settings/cli.json")
            self.assertTrue(os.path.isfile(cli_dest))
            self.assertFalse(os.path.islink(cli_dest))
            with open(cli_dest) as f:
                cli_data = json.load(f)
            self.assertEqual(cli_data["chat.agentEngine"], "v3")
            self.assertIs(cli_data["app.warnOnElevatedPrivileges"], False)
            self.assertEqual(cli_data["chat.defaultAgent"], "default-ctx")
            # Identities/auth remain isolated.
            self.assertFalse(os.path.exists(os.path.join(sandbox_home, ".kiro/identities")))


if __name__ == "__main__":
    unittest.main()
