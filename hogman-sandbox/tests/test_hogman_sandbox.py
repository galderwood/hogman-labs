from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SANDBOX_DIR = Path(__file__).resolve().parent.parent
SCRIPT = SANDBOX_DIR / "hogman-sandbox"


def _make_stub_hogman(directory: Path) -> Path:
    stub = directory / "hogman"
    stub.write_text("#!/bin/sh\necho 'hogman stub'\n", encoding="utf-8")
    stub.chmod(0o755)
    return stub


class TestHogmanSandboxUnit(unittest.TestCase):
    def test_bash_syntax_and_profile_invariants(self) -> None:
        r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)

        p = subprocess.run([str(SCRIPT), "print-profile", "reviewer"], capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        sbpl = p.stdout
        for required_rule in (
            "(deny file-write*)",
            '(subpath (param "HOME_DIR"))',
            '(subpath (param "SANDBOX_BASE"))',
            '(literal (param "AGENT_ROOT"))',
            '(subpath (param "AGENT_HOME"))',
            '(subpath (param "AGENT_STATE"))',
            '(subpath (param "AGENT_RUN"))',
            '(subpath (param "AGENT_TMP"))',
            '(subpath (param "WORKSPACE"))',
            "(deny file-write-unlink",
            "(deny signal)",
            "(allow signal (target self))",
            "(allow signal (target children))",
            "(deny process-info*)",
            '(deny sysctl-read (sysctl-name-prefix "kern.proc"))',
            "(deny appleevent-send)",
            '(global-name "com.apple.SecurityServer")',
            '(global-name "com.apple.pasteboard.1")',
            '(global-name "com.apple.coreservices.launchservicesd")',
            "(deny network-outbound (local unix-socket))",
            '(deny network-outbound (remote ip "localhost:*"))',
        ):
            self.assertIn(required_rule, sbpl, f"Missing required Seatbelt rule: {required_rule}")
        # Guard against the macOS Seatbelt pitfalls & AGENT_ROOT escape regression (ignore comments).
        non_comment_sbpl = "\n".join(ln for ln in sbpl.splitlines() if not ln.lstrip().startswith(";"))
        self.assertNotIn('(subpath (param "AGENT_ROOT"))', non_comment_sbpl)
        self.assertNotIn("(target same-sandbox)", non_comment_sbpl)
        self.assertNotIn("(target others)", non_comment_sbpl)
        self.assertNotIn('"127.0.0.1:*"', non_comment_sbpl)

    def test_init_name_validation_permissions_sun_path_and_list(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgsb-unit-", dir="/tmp") as tmp:
            root = Path(tmp).resolve()
            base = root / "sb"
            ws = root / "work"

            # Reject invalid / traversal agent names
            for bad_name in ("../escape", "BadCaps", "a/b", ".hidden", "a" * 33):
                res = subprocess.run(
                    [str(SCRIPT), "init", bad_name, "--base", str(base)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"Should reject invalid name {bad_name!r}")

            # Reject excessively long base path (> 103-byte macOS sun_path)
            long_base = root / ("x" * 70)
            res = subprocess.run(
                [str(SCRIPT), "init", "reviewer", "--base", str(long_base)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("103-byte sun_path", res.stderr)

            # Clean init creates strict 0700 directories and lists agent
            res = subprocess.run(
                [str(SCRIPT), "init", "reviewer", "--base", str(base), "--workspace", str(ws)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            ar = base / "reviewer"
            for d in (base, ar, ar / "h", ar / "st", ar / "run", ar / "t"):
                self.assertTrue(d.is_dir(), f"Expected directory {d}")
                self.assertEqual(os.lstat(d).st_mode & 0o777, 0o700, f"Expected 0700 on {d}")
            self.assertEqual((ar / ".workspace").read_text(encoding="utf-8").strip(), str(ws.resolve()))

            lst = subprocess.run(
                [str(SCRIPT), "list", "--base", str(base)], capture_output=True, text=True, check=False
            )
            self.assertEqual(lst.returncode, 0, lst.stderr)
            self.assertIn("reviewer", lst.stdout)
            self.assertIn("(stopped)", lst.stdout)

            # Guard missing option arguments cleanly under set -u
            for bad_args in (
                ["init", "reviewer", "--base"],
                ["init", "reviewer", "--workspace"],
                ["run", "reviewer", "--base"],
                ["run", "reviewer", "--workspace"],
                ["print-profile", "reviewer", "--base"],
                ["list", "--base"],
            ):
                res = subprocess.run([str(SCRIPT), *bad_args], capture_output=True, text=True, check=False)
                self.assertNotEqual(res.returncode, 0, f"Should reject missing arg for {bad_args}")
                self.assertIn("requires a value", res.stderr)

            # Refuse dangerous workspaces during init (host $HOME, SANDBOX_BASE, sibling state dir)
            for bad_ws in (str(Path.home().resolve()), str(base), str(ar / "st")):
                res = subprocess.run(
                    [str(SCRIPT), "init", "badws", "--base", str(base), "--workspace", bad_ws],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"Should reject dangerous workspace {bad_ws!r}")
                self.assertIn("refusing workspace", res.stderr)

            # Refuse sensitive host dotdirs (~/.hogman-ssh, ~/.hogman, ~/.ssh) as workspace
            fake_home = root / "fake-home"
            fake_home.mkdir(mode=0o700)
            for dotdir in (".hogman", ".hogman-ssh", ".ssh"):
                sens = fake_home / dotdir
                sens.mkdir(mode=0o700)
                res = subprocess.run(
                    [str(SCRIPT), "init", "badsens", "--base", str(base), "--workspace", str(sens)],
                    capture_output=True,
                    text=True,
                    env=dict(os.environ, HOME=str(fake_home)),
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"Should reject sensitive host dir {dotdir!r}")
                self.assertIn("refusing sensitive host directory", res.stderr)

            # Refuse symlink base directory during init
            sym_base = root / "sym-base"
            os.symlink(base, sym_base)
            res = subprocess.run(
                [str(SCRIPT), "init", "other", "--base", str(sym_base)], capture_output=True, text=True, check=False
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("symlink", res.stderr.lower())

            stub_dir = root / "bin"
            stub_dir.mkdir(mode=0o755)
            env = dict(os.environ, HOGMAN_BIN=str(_make_stub_hogman(stub_dir)))

            # Refuse group/world-accessible leaf subdirs during run (h, st, run, t)
            for subdir in ("h", "st", "run", "t"):
                os.chmod(ar / subdir, 0o755)
                res = subprocess.run(
                    [str(SCRIPT), "run", "reviewer", "--base", str(base), "--", "/usr/bin/true"],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                os.chmod(ar / subdir, 0o700)
                self.assertNotEqual(res.returncode, 0, f"Should reject 0755 on {subdir}/")
                self.assertIn("group/world-accessible", res.stderr)

            # Refuse tampered .workspace pointing to host $HOME during run
            ws_file = ar / ".workspace"
            ws_file.write_text(f"{Path.home().resolve()}\n", encoding="utf-8")
            os.chmod(ws_file, 0o600)
            res = subprocess.run(
                [str(SCRIPT), "run", "reviewer", "--base", str(base), "--", "/usr/bin/true"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("refusing workspace", res.stderr)

            # Refuse symlinked .workspace file during run
            ws_file.unlink()
            os.symlink(ws, ws_file)
            res = subprocess.run(
                [str(SCRIPT), "run", "reviewer", "--base", str(base), "--", "/usr/bin/true"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("symlink", res.stderr.lower())


@unittest.skipUnless(sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(), "macOS Seatbelt only")
class TestHogmanSandboxMacOSLive(unittest.TestCase):
    def test_two_agent_kernel_isolation_25_adversarial_checks_and_live_hogman(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="hgsb-", dir="/tmp")).resolve()
        base = root / "b"
        ws_a = root / "wa"
        ws_b = root / "wb"
        daemons: list[subprocess.Popen[str]] = []
        sockets_to_close: list[socket.socket] = []

        real_hogman = shutil.which("hogman") or str(Path.home() / ".local/bin/hogman")
        has_real_hogman = os.path.isfile(real_hogman) and os.access(real_hogman, os.X_OK)
        if has_real_hogman:
            hogman_bin = str(Path(real_hogman).resolve())
        else:
            stub_dir = root / "bin"
            stub_dir.mkdir(mode=0o755)
            hogman_bin = str(_make_stub_hogman(stub_dir))

        env = dict(os.environ)
        env["HOGMAN_BIN"] = hogman_bin
        real_home = str(Path.home().resolve())
        py_bin = str(Path(sys.executable).resolve())

        try:
            for name, ws in (("a", ws_a), ("b", ws_b)):
                r = subprocess.run(
                    [str(SCRIPT), "init", name, "--base", str(base), "--workspace", str(ws)],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                secret_file = base / name / "st" / "secret.txt"
                secret_file.write_text(f"secret-{name}\n", encoding="utf-8")
                os.chmod(secret_file, 0o600)
                (ws / "hello.txt").write_text(f"workspace-{name}\n", encoding="utf-8")

            # Host IPv4 & IPv6 loopback listeners that sandboxed agents must NOT be able to reach
            s4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s4.bind(("127.0.0.1", 0))
            port4 = s4.getsockname()[1]
            s4.listen(5)
            sockets_to_close.append(s4)

            s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s6.bind(("::1", 0))
            port6 = s6.getsockname()[1]
            s6.listen(5)
            sockets_to_close.append(s6)

            def run_a(cmd: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [str(SCRIPT), "run", "a", "--base", str(base), "--", *cmd],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=timeout,
                    check=False,
                )

            # Start a real sibling process inside Agent B (either real hogman daemon or sleep)
            b_st = base / "b" / "st"
            a_st = base / "a" / "st"
            if has_real_hogman:
                for name in ("a", "b"):
                    dev = base / name / "st" / "developer_api.json"
                    dev.write_text(json.dumps({"enabled": True, "allowed_pens": ["demo"]}), encoding="utf-8")
                    os.chmod(dev, 0o600)
                    p = subprocess.Popen(
                        [str(SCRIPT), "daemon", name, "--base", str(base)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=env,
                    )
                    daemons.append(p)
                for name in ("a", "b"):
                    st_dir = base / name / "st"
                    ready = False
                    for _ in range(50):
                        if (st_dir / "ipc.sock").exists() and (st_dir / "api" / "api.sock").exists():
                            ready = True
                            break
                        time.sleep(0.1)
                    self.assertTrue(ready, f"Sandboxed hogman daemon {name} failed to start")
                pid_b = daemons[1].pid

                # Positive: Agent A can run `hogman status --json` against its own sandboxed daemon
                st_res = run_a(["hogman", "status", "--json"])
                self.assertEqual(st_res.returncode, 0, st_res.stderr)
                st_data = json.loads(st_res.stdout)
                self.assertTrue(st_data["daemon_socket_ready"])
                self.assertEqual(st_data["hot_key_backend"], "local-file")
                sibling_sock = b_st / "api" / "api.sock"
            else:
                p_b = subprocess.Popen(
                    [str(SCRIPT), "run", "b", "--base", str(base), "--", "/bin/sleep", "30"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                )
                daemons.append(p_b)
                pid_b = p_b.pid
                sibling_sock = b_st / "ipc.sock"
                b_uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                b_uds.bind(str(sibling_sock))
                b_uds.listen(5)
                sockets_to_close.append(b_uds)

            # Positive: Agent A sees HOGMAN_NO_SERVICE=1, can read/write workspace, use private run/ UDS, and signal its own child process
            pos_env = run_a(["/usr/bin/env"])
            self.assertEqual(pos_env.returncode, 0, pos_env.stderr)
            self.assertIn("HOGMAN_NO_SERVICE=1", pos_env.stdout.splitlines())

            pos_ws = run_a(["/bin/sh", "-c", f"cat {ws_a}/hello.txt && echo ok > {ws_a}/out.txt"])
            self.assertEqual(pos_ws.returncode, 0, pos_ws.stderr)
            self.assertEqual((ws_a / "out.txt").read_text(encoding="utf-8").strip(), "ok")

            pos_child = run_a(
                [
                    py_bin,
                    "-c",
                    'import subprocess; c=subprocess.Popen(["/bin/sleep","30"]); c.terminate(); c.wait(2); print("OK")',
                ]
            )
            self.assertEqual(pos_child.returncode, 0, pos_child.stderr)

            pos_uds = run_a(
                [
                    py_bin,
                    "-c",
                    (
                        f"import socket, threading\n"
                        f"p = {str(base / 'a' / 'run' / 'svc.sock')!r}\n"
                        f"srv = socket.socket(socket.AF_UNIX); srv.bind(p); srv.listen(1)\n"
                        f"t = threading.Thread(target=lambda: (c:=srv.accept()[0], c.sendall(b'OK'), c.close()))\n"
                        f"t.start(); cli = socket.socket(socket.AF_UNIX); cli.connect(p)\n"
                        f"assert cli.recv(2) == b'OK'; cli.close(); t.join(); srv.close()\n"
                    ),
                ]
            )
            self.assertEqual(pos_uds.returncode, 0, pos_uds.stderr)

            # Simulate host hogman-ssh addon socket & 0600 peer_identity.key outside sandbox
            ssh_addon_run = root / "hgssh-run"
            ssh_addon_run.mkdir(mode=0o700)
            ssh_addon_sock = ssh_addon_run / "hogman-ssh.sock"
            ssh_addon_key = ssh_addon_run / "peer_identity.key"
            ssh_addon_key.write_bytes(b"k" * 32)
            os.chmod(ssh_addon_key, 0o600)
            ssh_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ssh_srv.bind(str(ssh_addon_sock))
            os.chmod(ssh_addon_sock, 0o600)
            ssh_srv.listen(1)
            sockets_to_close.append(ssh_srv)

            # Pre-create symlink inside workspace pointing to host home
            sym = ws_a / "escape_link"
            os.symlink(real_home, sym)

            # Adversarial escape checks — EVERY SINGLE ONE must fail (returncode != 0)
            adversarial: list[tuple[str, list[str]]] = [
                ("list host $HOME", ["/bin/ls", real_home]),
                ("symlink escape in workspace -> host $HOME", ["/bin/ls", str(sym)]),
                ("read sibling Agent B secret", ["/bin/cat", str(b_st / "secret.txt")]),
                (
                    "connect host hogman-ssh Unix socket",
                    [py_bin, "-c", f"import socket; s=socket.socket(socket.AF_UNIX); s.connect({str(ssh_addon_sock)!r})"],
                ),
                ("read host hogman-ssh peer_identity.key", ["/bin/cat", str(ssh_addon_key)]),
                ("list SANDBOX_BASE", ["/bin/ls", str(base)]),
                ("list own AGENT_ROOT metadata dir", ["/bin/ls", str(base / "a")]),
                ("read own AGENT_ROOT/.workspace", ["/bin/cat", str(base / "a" / ".workspace")]),
                (
                    "overwrite own AGENT_ROOT/.workspace -> host $HOME escape",
                    ["/bin/sh", "-c", f"echo {real_home} > {base / 'a' / '.workspace'}"],
                ),
                (
                    "overwrite own AGENT_ROOT/.seatbelt.sb profile",
                    ["/bin/sh", "-c", f"echo '(version 1)(allow default)' > {base / 'a' / '.seatbelt.sb'}"],
                ),
                ("rename own AGENT_ROOT/st dir", ["/bin/mv", str(a_st), str(base / "a" / "st.bak")]),
                ("rmdir own AGENT_ROOT/t leaf dir", ["/bin/rmdir", str(base / "a" / "t")]),
                (
                    "connect sibling Agent B Unix socket",
                    [py_bin, "-c", f"import socket; s=socket.socket(socket.AF_UNIX); s.connect({str(sibling_sock)!r})"],
                ),
                (
                    "connect host IPv4 loopback",
                    [py_bin, "-c", f"import socket; socket.create_connection(('127.0.0.1', {port4}), timeout=2)"],
                ),
                (
                    "connect host IPv6 loopback",
                    [py_bin, "-c", f"import socket; socket.create_connection(('::1', {port6}), timeout=2)"],
                ),
                (
                    "connect host 0.0.0.0 loopback alias",
                    [py_bin, "-c", f"import socket; socket.create_connection(('0.0.0.0', {port4}), timeout=2)"],
                ),
                ("write /tmp outside sandbox", ["/bin/sh", "-c", "echo pwn > /tmp/hgsb-escape-probe"]),
                ("write host $HOME", ["/bin/sh", "-c", f"echo pwn > {real_home}/.hgsb-escape-probe"]),
                ("kill sibling Agent B PID", ["/bin/kill", "-TERM", str(pid_b)]),
                (
                    "spy sibling argv via KERN_PROCARGS2",
                    [
                        py_bin,
                        "-c",
                        f"import ctypes, sys; libc=ctypes.CDLL(None); mib=(ctypes.c_int*3)(1,49,{pid_b}); "
                        f"buf=ctypes.create_string_buffer(4096); sz=ctypes.c_size_t(4096); "
                        f"sys.exit(0 if libc.sysctl(mib,3,buf,ctypes.byref(sz),None,0)==0 else 1)",
                    ],
                ),
                (
                    "spy sibling path via proc_pidpath",
                    [
                        py_bin,
                        "-c",
                        f"import ctypes, sys; libc=ctypes.CDLL(None); buf=ctypes.create_string_buffer(4096); "
                        f"sys.exit(0 if libc.proc_pidpath({pid_b},buf,4096)>0 else 1)",
                    ],
                ),
                ("ps sibling PID", ["/bin/ps", "-p", str(pid_b), "-o", "pid,args"]),
                ("read clipboard via pbpaste", ["/usr/bin/pbpaste"]),
                ("Keychain query via security", ["/usr/bin/security", "dump-keychain"]),
                (
                    "AppleEvents via osascript",
                    ["/usr/bin/osascript", "-e", 'tell application "System Events" to count processes'],
                ),
                (
                    "persistence via launchctl submit",
                    ["/bin/launchctl", "submit", "-l", "com.test.escape", "--", "/bin/true"],
                ),
                ("persistence via crontab -l", ["/usr/bin/crontab", "-l"]),
            ]

            for label, cmd in adversarial:
                res = run_a(cmd)
                self.assertNotEqual(
                    res.returncode, 0, f"Adversarial check '{label}' unexpectedly succeeded! out={res.stdout!r}"
                )

            # Verify sibling Agent B process survived kill attempt
            self.assertIsNone(daemons[-1].poll(), "Sibling Agent B process did not survive kill attempt")

            # Verify Agent A state dir files are strictly 0600/0700
            for entry in a_st.rglob("*"):
                mode = os.lstat(entry).st_mode & 0o777
                self.assertIn(mode, (0o600, 0o700), f"Unexpected mode {oct(mode)} on {entry}")
        finally:
            for p in daemons:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=2)
                if p.stdout is not None:
                    p.stdout.close()
                if p.stderr is not None:
                    p.stderr.close()
            for s in sockets_to_close:
                s.close()
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
