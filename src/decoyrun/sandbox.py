"""Build and run the bubblewrap sandbox, traced by strace from the outside."""

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

HOME = "/home/dev"
WORK = "/work"
SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"

SYSCALLS = (
    "open,openat,openat2,creat,execve,execveat,connect,"
    "sendto,sendmsg,sendmmsg,recvfrom,recvmsg,recvmmsg,write,writev,"
    "clone,clone3,fork,vfork,"
    "rename,renameat,renameat2,link,linkat,symlink,symlinkat,io_uring_setup"
)

# Large, or replaced by decoys. Everything else in the project is copied.
SKIP_IN_COPY = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "target"}

# Toolchains that live in the real home. Only these exact version directories are
# exposed, because their parents (~/.cargo, ~/.npm) can hold real credentials.
HOME_TOOLCHAINS = (
    ".nvm/versions/node/*",
    ".pyenv/versions/*",
    ".rustup/toolchains/*",
    ".cargo/bin",
    ".local/share/fnm/node-versions/*/installation",
    ".local/share/mise/installs/*/*",
    ".asdf/installs/*/*",
)


class SandboxError(Exception):
    """The sandbox could not be started."""


@dataclass
class Sandbox:
    home: Path
    work: Path
    network: bool = True
    env: dict[str, str] = field(default_factory=dict)
    read_only: list[Path] = field(default_factory=list)


def tool(name: str) -> str:
    found = shutil.which(name)
    if found is None:
        package = "bubblewrap" if name == "bwrap" else name
        raise SandboxError(f"{name} is not installed. On Debian or Ubuntu: sudo apt install {package}")
    return found


def is_env_file(name: str) -> bool:
    return name == ".env" or name.startswith(".env.")


def copy_project(source: Path, destination: Path) -> None:
    """Copy the project without bulky directories or its real .env files."""

    def ignore(_directory: str, names: list[str]) -> set[str]:
        return {name for name in names if name in SKIP_IN_COPY or is_env_file(name)}

    shutil.copytree(source, destination, symlinks=True, ignore=ignore, dirs_exist_ok=True)


def find_toolchains(home: Path, path: str) -> tuple[list[Path], list[str]]:
    """Return (home directories to expose, PATH entries that exist in the sandbox)."""
    allowed = [match for pattern in HOME_TOOLCHAINS for match in home.glob(pattern)]
    roots: list[Path] = []
    entries: list[str] = []
    for entry in path.split(os.pathsep):
        directory = Path(entry)
        if directory.is_relative_to("/usr") or directory.is_relative_to("/opt"):
            entries.append(entry)
            continue
        root = next((r for r in allowed if directory == r or r in directory.parents), None)
        if root is None:
            continue
        entries.append(entry)
        if root not in roots:
            roots.append(root)
    return roots, entries


def bwrap_command(sandbox: Sandbox, command: list[str], toolchains: list[Path]) -> list[str]:
    args = [tool("bwrap"), "--unshare-all", "--unshare-user", "--disable-userns",
            "--die-with-parent", "--new-session", "--cap-drop", "ALL"]
    if sandbox.network:
        args.append("--share-net")
    args += ["--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc"]
    for name in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
        system = Path("/", name)
        if system.is_symlink():
            args += ["--symlink", os.readlink(system), str(system)]
        elif system.is_dir():
            args += ["--ro-bind", str(system), str(system)]
    if Path("/opt").is_dir():
        args += ["--ro-bind", "/opt", "/opt"]
    args += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run"]
    # Often a symlink into /run, which is otherwise hidden (it holds docker.sock and friends).
    resolver = Path("/etc/resolv.conf").resolve()
    if resolver.is_file() and not resolver.is_relative_to("/etc"):
        args += ["--ro-bind", str(resolver), str(resolver)]
    for directory in [*toolchains, *sandbox.read_only]:
        args += ["--ro-bind", str(directory), str(directory)]
    args += ["--bind", str(sandbox.home), HOME, "--bind", str(sandbox.work), WORK, "--chdir", WORK]
    return [*args, "--", *command]


def clean_environment(sandbox: Sandbox, path: str) -> dict[str, str]:
    return {
        "HOME": HOME,
        "USER": "dev",
        "LOGNAME": "dev",
        "SHELL": "/bin/bash",
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "TERM": os.environ.get("TERM", "dumb"),
        "PATH": path,
        # npm and pip read these empty files instead of ~/.npmrc and ~/.netrc, also when they
        # start themselves again. So a read of the decoys is never just the installer at work.
        "NPM_CONFIG_USERCONFIG": f"{HOME}/.config/npm/npmrc",
        "NETRC": f"{HOME}/.config/netrc",
        **sandbox.env,
    }


def run(sandbox: Sandbox, command: list[str], log: Path, timeout: float | None) -> int:
    """Run command and write the strace log. Returns the exit code, 124 on timeout."""
    real_home = Path.home()
    toolchains, entries = find_toolchains(real_home, os.environ.get("PATH", ""))
    path = os.pathsep.join([*entries, SYSTEM_PATH])
    # strace runs outside the sandbox: the command cannot see, stop or edit the log.
    # io_uring can open files without a syscall per file, so it is made unavailable.
    strace = [
        tool("strace"), "-f", "-yy", "--pidns-translation", "--seccomp-bpf", "-qq",
        "-s", "512", "-ttt", "-o", str(log),
        "-e", f"trace={SYSCALLS}", "-e", "inject=io_uring_setup:error=ENOSYS",
    ]  # fmt: skip
    # The environment is replaced here and not with bwrap --clearenv: that option leaves the
    # real one readable in /proc/1/environ, because bwrap itself is PID 1 in the sandbox.
    process = subprocess.Popen(
        [*strace, *bwrap_command(sandbox, command, toolchains)],
        stdin=subprocess.DEVNULL,
        stdout=2,  # the command talks on stderr, so stdout holds only the report
        env=clean_environment(sandbox, path),
    )
    try:
        return process.wait(timeout)
    except subprocess.TimeoutExpired:
        return 124
    finally:
        if process.poll() is None:
            # Killing strace alone would only detach it. Killing bwrap ends the whole sandbox.
            subprocess.run(["pkill", "-KILL", "-P", str(process.pid)], check=False)
            try:
                process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
