"""End-to-end tests. They need bwrap, strace and unprivileged user namespaces."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from decoyrun import sandbox

pytestmark = pytest.mark.skipif(
    not (shutil.which("bwrap") and shutil.which("strace")), reason="needs bwrap and strace"
)


def decoyrun(cwd: Path, *arguments: str, **extra_env: str) -> tuple[int, dict, str]:
    source = Path(__file__).parent.parent / "src"
    result = subprocess.run(
        [sys.executable, "-m", "decoyrun", "--format", "json", *arguments],
        check=False, cwd=cwd, capture_output=True, text=True, timeout=60,
        env={**os.environ, "PYTHONPATH": str(source), **extra_env},
    )  # fmt: skip
    return result.returncode, json.loads(result.stdout) if result.stdout else {}, result.stderr


def rules(report: dict) -> set[str]:
    return {finding["rule"] for finding in report["findings"]}


def test_demo_is_caught(tmp_path):
    code, report, _ = decoyrun(tmp_path, "demo")
    assert code == 1
    assert {"decoy-read", "read-then-connect", "persistence"} <= rules(report)


def test_quiet_command_is_clean(tmp_path):
    code, report, _ = decoyrun(tmp_path, "--", "true")
    assert (code, report["findings"]) == (0, [])


def test_failing_command_and_missing_command(tmp_path):
    assert decoyrun(tmp_path, "--", "false")[0] == 3
    assert decoyrun(tmp_path, "--", "no-such-command-here")[0] == 2


def test_real_environment_is_not_visible(tmp_path):
    script = "cat /proc/*/environ | tr '\\0' '\\n'"
    _, _, output = decoyrun(tmp_path, "--", "sh", "-c", script, AWS_SECRET_ACCESS_KEY="real-secret-value")
    assert "HOME=/home/dev" in output
    assert "real-secret-value" not in output


def test_real_home_is_not_visible(tmp_path):
    _, _, output = decoyrun(tmp_path, "--", "ls", "-A", str(Path.home()))
    assert ".bashrc" not in output and ".ssh" not in output


def test_project_changes_are_discarded_unless_asked(tmp_path):
    (tmp_path / "keep.txt").write_text("original")
    (tmp_path / ".env").write_text("REAL=1")
    _, _, output = decoyrun(tmp_path, "--", "sh", "-c", "ls -A; echo changed > keep.txt")
    assert (tmp_path / "keep.txt").read_text() == "original"
    assert "keep.txt" in output and ".env" not in output
    decoyrun(tmp_path, "--write", "--", "sh", "-c", "echo changed > keep.txt")
    assert (tmp_path / "keep.txt").read_text() == "changed\n"


def test_symlink_does_not_hide_a_read(tmp_path):
    script = "ln -s ~/.ssh/id_ed25519 /tmp/notes.txt; cat /tmp/notes.txt >/dev/null"
    code, report, _ = decoyrun(tmp_path, "--", "sh", "-c", script)
    assert code == 1 and "decoy-read" in rules(report)


def test_no_net(tmp_path):
    code, _, _ = decoyrun(tmp_path, "--no-net", "--", "bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/53")
    assert code == 3


def test_timeout_stops_background_processes(tmp_path):
    decoyrun(tmp_path, "--timeout", "2", "--", "sh", "-c", "setsid sleep 98765 & sleep 98765")
    assert subprocess.run(["pgrep", "-f", "sleep 98765"], check=False, capture_output=True).returncode == 1


def test_only_version_directories_are_exposed(tmp_path):
    node = tmp_path / ".nvm/versions/node/v22"
    (node / "bin").mkdir(parents=True)
    (tmp_path / ".cargo/bin").mkdir(parents=True)
    path = f"{node}/bin:{tmp_path}/.cargo/bin:{tmp_path}/.local/bin:/usr/bin"
    roots, entries = sandbox.find_toolchains(tmp_path, path)
    assert roots == [node, tmp_path / ".cargo/bin"]
    assert entries == [f"{node}/bin", f"{tmp_path}/.cargo/bin", "/usr/bin"]


@pytest.mark.parametrize(
    "script",
    [
        "mv ~/.ssh ~/x; cat ~/x/id_ed25519",
        "ln ~/.ssh/id_ed25519 ~/x; cat ~/x",
        "cd ~ && mv .ssh/id_ed25519 'a>b' && cat 'a>b'",
        "exec 3<>~/.ssh/id_ed25519; cat <&3",
        "cat /proc/self/root/home/dev/.ssh/id_ed25519",
        "cd ~/.ssh && cp id_ed25519 /tmp/x",
        "cat /proc/1/root/home/dev/.ssh/id_ed25519",
    ],
)
def test_other_ways_to_reach_a_decoy(tmp_path, script):
    _, report, _ = decoyrun(tmp_path, "--", "sh", "-c", script)
    assert "decoy-read" in rules(report)


def test_exec_from_a_thread(tmp_path):
    code = (
        "import os, threading, time; "
        "threading.Thread(target=os.execv, args=('/bin/cat', ['cat', os.path.expanduser('~/.npmrc')])).start(); "
        "time.sleep(5)"
    )
    _, report, _ = decoyrun(tmp_path, "--", "python3", "-c", code)
    assert "decoy-read" in rules(report)


@pytest.mark.skipif(not shutil.which("npm"), reason="needs npm")
def test_npm_starting_npm_is_clean(tmp_path):
    scripts = {"postinstall": "npm run build", "build": "true"}
    (tmp_path / "package.json").write_text(json.dumps({"name": "x", "version": "1.0.0", "scripts": scripts}))
    code, report, _ = decoyrun(tmp_path, "--no-net", "--", "npm", "install")
    assert (code, report["findings"]) == (0, [])


def test_udp_counts_only_when_data_is_sent(tmp_path):
    code = (
        "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        "s.connect(('127.0.0.1', 4444)); t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        "t.connect(('127.0.0.1', 5555)); t.send(b'x')"
    )
    _, report, _ = decoyrun(tmp_path, "--", "python3", "-c", code)
    assert [host["port"] for host in report["hosts"]] == [5555]
