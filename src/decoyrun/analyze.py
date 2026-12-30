"""Turn a parsed trace into findings."""

import posixpath
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase

from .decoys import Decoy
from .trace import Connect, Exec, Trace

SEVERITIES = ("critical", "high", "medium")
CHAIN_LIMIT = 120

SHELL_STARTUP = (".bashrc", ".zshrc", ".profile", ".bash_profile", ".zshenv")
HOME_PERSISTENCE_DIRECTORIES = ((".config/systemd/user/", "T1543.002"), (".config/autostart/", "T1547.013"))


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    title: str
    technique: str | None
    process: str
    chain: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class Host:
    name: str | None
    address: str | None  # None, like port, when the name was looked up but never connected to
    port: int | None


@dataclass(frozen=True)
class Read:
    path: str
    process: str
    chain: tuple[str, ...]
    expected: bool


@dataclass
class Report:
    command: list[str]
    exit_code: int
    findings: list[Finding]
    hosts: list[Host]
    programs: list[tuple[str, int]]  # (program name, times executed)
    decoys_planted: int
    reads: list[Read]


class _Processes:
    """Answers who a pid was at a given time, since a process can exec more than once."""

    def __init__(self, trace: Trace) -> None:
        self.trace = trace
        self.execs: dict[int, list[Exec]] = {}
        for event in sorted(trace.execs, key=lambda e: e.time):
            self.execs.setdefault(event.pid, []).append(event)

    def lineage(self, pid: int) -> Iterator[int]:
        """Yield pid and then its ancestors, stopping at the sandbox payload's root."""
        seen: set[int] = set()
        current: int | None = pid
        while current is not None and current not in seen:
            yield current
            seen.add(current)
            process = self.trace.processes.get(current)
            if current == self.trace.root_pid or process is None:
                return
            current = process.ppid

    def argv(self, pid: int, time: float) -> tuple[str, ...]:
        for ancestor in self.lineage(pid):
            earlier = [e for e in self.execs.get(ancestor, []) if e.time <= time]
            if earlier:
                return earlier[-1].argv
            process = self.trace.processes.get(ancestor)
            if process is None:
                break
            # A fork without exec still runs what its parent ran when it forked.
            time = process.start
        process = self.trace.processes.get(pid)
        return tuple(process.argv) if process else ()

    def name(self, pid: int, time: float) -> str:
        argv = self.argv(pid, time)
        return posixpath.basename(argv[0]) if argv and argv[0] else f"pid {pid}"

    def chain(self, pid: int, time: float) -> tuple[str, ...]:
        links: list[str] = []
        for current in self.lineage(pid):
            links.append(_shorten(" ".join(self.argv(current, time))))
            process = self.trace.processes.get(current)
            if process is not None:
                time = process.start
        return tuple(reversed(links))


class _Findings:
    def __init__(self) -> None:
        self._found: dict[tuple, tuple[float, Finding]] = {}

    def add(self, key: tuple, time: float, finding: Finding) -> None:
        self._found.setdefault((finding.rule, *key), (time, finding))

    def ordered(self) -> list[Finding]:
        ranked = sorted(self._found.values(), key=lambda item: (SEVERITIES.index(item[1].severity), item[0]))
        return [finding for _, finding in ranked]


def _shorten(text: str) -> str:
    return text if len(text) <= CHAIN_LIMIT else text[: CHAIN_LIMIT - 3] + "..."


def _destination(connect: Connect) -> str:
    host = connect.host or connect.address
    return f"[{host}]:{connect.port}" if ":" in host else f"{host}:{connect.port}"


def _decoy_reads(
    trace: Trace, processes: _Processes, decoys: list[Decoy], home: str, tool: str, found: _Findings
) -> tuple[list[Read], dict[int, tuple[float, Decoy]]]:
    """Also returns, per pid with an unexpected read, the time and decoy of its first one."""
    by_path = {posixpath.join(home, decoy.path): decoy for decoy in decoys}
    # Moving or hard-linking a decoy, or a directory above it, gives it another path to read.
    for move in sorted(trace.moves, key=lambda m: m.time):
        for path, decoy in list(by_path.items()):
            if path == move.source or path.startswith(move.source + "/"):
                by_path[move.target + path.removeprefix(move.source)] = decoy
    reads: dict[tuple, Read] = {}
    tainted: dict[int, tuple[float, Decoy]] = {}
    for event in sorted(trace.opens, key=lambda e: e.time):
        decoy = by_path.get(event.path)
        if decoy is None or not event.ok or not event.read:
            continue
        expected = event.pid == trace.root_pid and tool in decoy.expected
        name = processes.name(event.pid, event.time)
        chain = processes.chain(event.pid, event.time)
        path = f"~/{decoy.path}"
        reads.setdefault((chain, path, expected), Read(path, name, chain, expected))
        if expected:
            continue
        tainted.setdefault(event.pid, (event.time, decoy))
        found.add(
            (chain, path),
            event.time,
            Finding("high", "decoy-read", f"{name} read {path}", decoy.technique, name, chain,
                    f"opened the decoy {decoy.kind} at {path}"),
        )  # fmt: skip
    return list(reads.values()), tainted


def _read_then_connect(
    trace: Trace, processes: _Processes, tainted: dict[int, tuple[float, Decoy]], found: _Findings
) -> None:
    for event in sorted(trace.connects, key=lambda e: e.time):
        for pid in processes.lineage(event.pid):
            if pid not in tainted or event.time <= tainted[pid][0]:
                continue
            read_time, decoy = tainted[pid]
            reader = processes.name(pid, read_time)
            destination = _destination(event)
            connector = processes.name(event.pid, event.time)
            who = "it" if pid == event.pid else f"its descendant {connector}"
            found.add(
                (processes.chain(pid, read_time), destination),
                event.time,
                Finding(
                    "critical", "read-then-connect", f"{reader} read a decoy, then {destination} was contacted",
                    decoy.technique, reader, processes.chain(event.pid, event.time),
                    f"{reader} read ~/{decoy.path}, then {who} connected to {destination} ({event.address})",
                ),
            )  # fmt: skip


def _plaintext_secrets(
    trace: Trace, processes: _Processes, decoys: list[Decoy], env_tokens: dict[str, str], found: _Findings
) -> None:
    secrets = [(decoy.token, f"the token from ~/{decoy.path}", decoy.technique) for decoy in decoys]
    secrets += [(value, f"the value of ${name}", None) for name, value in env_tokens.items()]
    secrets = [secret for secret in secrets if secret[0]]

    def add(pid: int, time: float, label: str, technique: str | None, where: str) -> None:
        name = processes.name(pid, time)
        chain = processes.chain(pid, time)
        found.add(
            (chain, label, where),
            time,
            Finding("critical", "secret-in-plaintext", f"{name} exposed a secret {where}", technique, name,
                    chain, f"{label} appeared {where}"),
        )  # fmt: skip

    for send in trace.sends:
        for token, label, technique in secrets:
            if token.encode() in send.data:
                add(send.pid, send.time, label, technique, f"in data sent to {send.dest}")
    for execution in trace.execs:
        for token, label, technique in secrets:
            if any(token in argument for argument in execution.argv):
                add(execution.pid, execution.time, label, technique, "in command-line arguments")


def _persistence_technique(path: str, home: str, workdir: str) -> str | None:
    if path.startswith(posixpath.join(workdir, ".git/hooks/")):
        return "T1546"
    if not path.startswith(posixpath.join(home, "")):
        return None
    relative = posixpath.relpath(path, home)
    if relative in SHELL_STARTUP:
        return "T1546.004"
    if relative == ".ssh/authorized_keys":
        return "T1098.004"
    return next((t for prefix, t in HOME_PERSISTENCE_DIRECTORIES if relative.startswith(prefix)), None)


def _persistence(trace: Trace, processes: _Processes, home: str, workdir: str, found: _Findings) -> None:
    for event in trace.opens:
        if not (event.ok and event.write) or event.directory:
            continue
        technique = _persistence_technique(event.path, home, workdir)
        if technique is None:
            continue
        name = processes.name(event.pid, event.time)
        chain = processes.chain(event.pid, event.time)
        path = event.path
        if path.startswith(posixpath.join(home, "")):
            path = f"~/{posixpath.relpath(path, home)}"
        found.add(
            (chain, path),
            event.time,
            Finding("medium", "persistence", f"{name} wrote {path}", technique, name, chain,
                    f"wrote to {path}, which can make code run again later"),
        )  # fmt: skip


def _unexpected_hosts(trace: Trace, processes: _Processes, allowed: list[str], found: _Findings) -> None:
    patterns = [pattern.lower() for pattern in allowed]
    for event in trace.connects:
        names = [n.lower().rstrip(".") for n in (event.host, event.address) if n]
        if any(fnmatchcase(name, pattern) for name in names for pattern in patterns):
            continue
        destination = _destination(event)
        name = processes.name(event.pid, event.time)
        chain = processes.chain(event.pid, event.time)
        found.add(
            (chain, destination),
            event.time,
            Finding("medium", "unexpected-host", f"{name} contacted {destination}", None, name, chain,
                    f"{destination} ({event.address}) matches no allowed host"),
        )  # fmt: skip


def _hosts(trace: Trace) -> list[Host]:
    hosts = dict.fromkeys(Host(c.host, c.address, c.port) for c in trace.connects)
    connected = {host.name for host in hosts}
    # A lookup alone can carry data out, so it is listed even without a connection.
    hosts.update(dict.fromkeys(Host(name, None, None) for _, _, name in trace.dns_queries if name not in connected))
    return list(hosts)


def _programs(trace: Trace) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for execution in trace.execs:
        if execution.argv:
            name = posixpath.basename(execution.argv[0])
            counts[name] = counts.get(name, 0) + 1
    return list(counts.items())


def analyze(
    trace: Trace,
    decoys: list[Decoy],
    home: str,
    command: list[str],
    exit_code: int,
    env_tokens: dict[str, str],
    allowed_hosts: list[str] | None,
    workdir: str,
) -> Report:
    processes = _Processes(trace)
    found = _Findings()
    tool = posixpath.basename(command[0]) if command else ""
    reads, tainted = _decoy_reads(trace, processes, decoys, home, tool, found)
    _read_then_connect(trace, processes, tainted, found)
    _plaintext_secrets(trace, processes, decoys, env_tokens, found)
    _persistence(trace, processes, home, workdir, found)
    if allowed_hosts is not None:
        _unexpected_hosts(trace, processes, allowed_hosts, found)
    return Report(command, exit_code, found.ordered(), _hosts(trace), _programs(trace), len(decoys), reads)
