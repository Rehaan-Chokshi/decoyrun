"""Parse `strace -f -yy --pidns-translation -ttt` output into typed events."""

import ipaddress
import posixpath
import re
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field


@dataclass
class Process:
    pid: int
    ppid: int | None
    argv: list[str]
    start: float


@dataclass(frozen=True)
class FileOpen:
    time: float
    pid: int
    path: str
    write: bool
    directory: bool
    ok: bool
    read: bool = True  # False when opened only for writing


@dataclass(frozen=True)
class Move:
    """A rename or hard link, after which the same content has another path."""

    time: float
    pid: int
    source: str
    target: str


@dataclass(frozen=True)
class Exec:
    time: float
    pid: int
    ppid: int | None
    argv: tuple[str, ...]


@dataclass(frozen=True)
class Connect:
    time: float
    pid: int
    address: str
    port: int
    host: str | None


@dataclass(frozen=True)
class Send:
    time: float
    pid: int
    data: bytes
    dest: str


@dataclass
class Trace:
    processes: dict[int, Process] = field(default_factory=dict)
    opens: list[FileOpen] = field(default_factory=list)
    moves: list[Move] = field(default_factory=list)
    execs: list[Exec] = field(default_factory=list)
    connects: list[Connect] = field(default_factory=list)
    sends: list[Send] = field(default_factory=list)
    dns_queries: list[tuple[float, int, str]] = field(default_factory=list)
    root_pid: int | None = None


@dataclass(frozen=True)
class _Call:
    time: float
    pid: int
    name: str
    args: list[str]
    value: str  # "?" when the call never returned
    annotation: str
    error: str
    result: str


_STRING = r'"[^"\\]*(?:\\.[^"\\]*)*"'
# Sockets contain "->", so they end at "]>"; other annotations may nest one "<char 1:3>".
_ANNOTATION = (
    rf'<(?:[A-Za-z][\w-]*:\[(?:{_STRING}|(?!\]>)[^"])*\]>'
    r"|(?:[^<>]|<[^<>]*>)*>)"
)
_TOKEN = re.compile(rf'{_STRING}|/\*.*?\*/|(?<=\w){_ANNOTATION}|[()\[\]{{}},]|"')
_LINE = re.compile(r"\s*(\d{1,10})\s+(\d{1,12}\.\d+) (.*)")
_CALL = re.compile(r"(\w+)\(")
_RESUMED = re.compile(r"<\.\.\. (\w+) resumed>(.*)")
_SUPERSEDED = re.compile(r"\+\+\+ superseded by execve in pid (\d{1,10})")
_RESULT = re.compile(rf"\s*=\s*(-?\d+|0x[0-9a-f]+|\?)({_ANNOTATION})?(?: (E[A-Z0-9_]+))?")
_TRANSLATED = re.compile(r"\s*=\s*\d+ /\* (\d{1,10}) in strace's PID NS \*/")
_ESCAPE = re.compile(rb"\\(x[0-9a-fA-F]{2}|[0-7]{1,3}|.)", re.DOTALL)
_SIMPLE_ESCAPES = {b"n": b"\n", b"t": b"\t", b"r": b"\r", b"v": b"\v", b"f": b"\f"}
_SOCKET = re.compile(r"\w+<((?:TCP|UDP)(?:v6)?):\[(.*)\]>")
_UNFINISHED = " <unfinished ...>"
_CLONES = {"clone", "clone3", "fork", "vfork"}
_ATTEMPTS = {"EINPROGRESS", "ECONNREFUSED", "ENETUNREACH", "EHOSTUNREACH", "ETIMEDOUT"}
_WRITE_FLAGS = {"O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"}
_SENDS = {"sendto", "sendmsg", "sendmmsg", "write", "writev"}
_RECEIVES = {"recvfrom", "recvmsg", "recvmmsg"}
# name -> (index of destination dirfd or None, index of destination path)
_DESTINATIONS = {
    "rename": (None, 1),
    "renameat": (2, 3),
    "renameat2": (2, 3),
    "link": (None, 1),
    "linkat": (2, 3),
    "symlink": (None, 1),
    "symlinkat": (1, 2),
}


def _split(text: str, start: int) -> tuple[list[str], int]:
    """Split the bracketed group whose body begins at `start` on its top-level commas."""
    items: list[str] = []
    depth = 0
    begin = start
    for match in _TOKEN.finditer(text, start):
        token = match.group()
        if token in ("(", "[", "{"):
            depth += 1
        elif token in (")", "]", "}"):
            if depth == 0:
                items.append(text[begin : match.start()].strip())
                return [item for item in items if item], match.end()
            depth -= 1
        elif token == "," and depth == 0:
            items.append(text[begin : match.start()].strip())
            begin = match.end()
        elif token == '"':
            break
    raise ValueError("unterminated group")


def _group(text: str) -> list[str]:
    return _split(text, 1)[0] if text.startswith(("{", "[")) else []


def _fields(text: str) -> dict[str, str]:
    pairs = (item.partition("=") for item in _group(text))
    return {key: value for key, separator, value in pairs if separator}


def _unescape(text: str) -> bytes:
    def replace(match: re.Match[bytes]) -> bytes:
        code = match.group(1)
        if code[:1] == b"x" and len(code) == 3:
            return bytes([int(code[1:], 16)])
        if code[:1] in b"01234567":
            return bytes([int(code, 8) & 0xFF])
        return _SIMPLE_ESCAPES.get(code, code)

    return _ESCAPE.sub(replace, text.encode("utf-8", "surrogateescape"))


def _text(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


def _bytes(argument: str) -> bytes:
    """Decode a quoted string argument; anything else (NULL, an address) is empty."""
    if not argument.startswith('"'):
        return b""
    return _unescape(argument[1 : argument.rindex('"')])


def _annotation_path(annotated: str) -> str:
    start = annotated.find("<")
    if start < 0:
        return ""
    inner = annotated[start + 1 :].removesuffix("(deleted)").removesuffix(">")
    inner = re.sub(r"<(?:char|block) [^<>]*>$", "", inner).removesuffix(" (deleted)")
    return _text(_unescape(inner))


def _join(base: str, path: str) -> str:
    return posixpath.normpath(posixpath.join(base, path)) if path else base


def _address(text: str) -> str:
    address = ipaddress.ip_address(text)
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def _sockaddr(text: str) -> tuple[str, int] | None:
    items = _group(text)
    fields = _fields(text)
    family = fields.get("sa_family")
    if family == "AF_INET":
        port, quoted = fields["sin_port"], fields["sin_addr"]
    elif family == "AF_INET6":
        port = fields["sin6_port"]
        quoted = next(item for item in items if item.startswith("inet_pton("))
    else:
        return None
    address = re.search(r'"([^"]*)"', quoted)
    number = re.search(r"\d+", port)
    if not address or not number:
        return None
    return _address(address.group(1)), int(number.group())


def _endpoint(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _messages(call: _Call) -> list[tuple[bytes, str]]:
    """Return (payload, sockaddr text) for each message of an I/O call."""
    name, args = call.name, call.args
    if name in ("write", "read"):
        return [(_bytes(args[1]), "")]
    if name in ("sendto", "recvfrom"):
        return [(_bytes(args[1]), args[4] if len(args) > 4 else "")]
    if name == "writev":
        return [(_iov(args[1]), "")]
    if name in ("sendmsg", "recvmsg"):
        headers = [args[1]]
    else:
        headers = [_fields(item).get("msg_hdr", "") for item in _group(args[1])]
    return [
        (_iov(header.get("msg_iov", "")), header.get("msg_name", ""))
        for header in map(_fields, headers)
    ]


def _iov(text: str) -> bytes:
    return b"".join(_bytes(_fields(item).get("iov_base", "")) for item in _group(text))


def _dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """Return the name at `offset` and the offset following it."""
    labels: list[bytes] = []
    end = None
    jumps = 0
    while True:
        length = data[offset]
        if length >= 0xC0:
            jumps += 1
            if jumps > 16:
                raise ValueError("compression loop")
            end = offset + 2 if end is None else end
            offset = (length & 0x3F) << 8 | data[offset + 1]
            continue
        offset += 1
        if length == 0:
            return _text(b".".join(labels)), offset if end is None else end
        if offset + length > len(data) or len(labels) >= 128:
            raise ValueError("bad label")
        labels.append(data[offset : offset + length])
        offset += length


def _dns(data: bytes) -> tuple[bool, str, list[str]] | None:
    """Return (is_response, question name, A/AAAA addresses), tolerating truncation."""
    try:
        _, flags, questions, answers = struct.unpack_from("!4H", data)
        if not questions:
            return None
        name, offset = _dns_name(data, 12)
    except (ValueError, IndexError, struct.error):
        return None
    addresses: list[str] = []
    try:
        offset += 4
        for _ in range(questions - 1):
            offset = _dns_name(data, offset)[1] + 4
        for _ in range(answers):
            offset = _dns_name(data, offset)[1]
            kind, _, _, size = struct.unpack_from("!HHIH", data, offset)
            offset += 10
            record = data[offset : offset + size]
            if len(record) == size and (kind, size) in ((1, 4), (28, 16)):
                addresses.append(_address(ipaddress.ip_address(record).compressed))
            offset += size
    except (ValueError, IndexError, struct.error):
        pass
    return bool(flags & 0x8000), name, addresses


def _parse_call(time: float, pid: int, body: str) -> _Call | None:
    head = _CALL.match(body)
    if not head:
        return None
    try:
        args, end = _split(body, head.end())
    except ValueError:
        return None
    result = body[end:]
    match = _RESULT.match(result)
    value, annotation, error = match.groups("") if match else ("?", "", "")
    return _Call(time, pid, head.group(1), args, value, annotation, error, result)


def _calls(lines: Iterable[str]) -> list[_Call]:
    """Stitch unfinished/resumed lines and return calls ordered by entry time."""
    pending: dict[int, tuple[float, str]] = {}
    calls: list[_Call] = []

    def add(time: float, pid: int, body: str) -> None:
        if call := _parse_call(time, pid, body):
            calls.append(call)

    for line in lines:
        match = _LINE.fullmatch(line.rstrip("\r\n"))
        if not match:
            continue
        pid, time, body = int(match[1]), float(match[2]), match[3]
        if superseded := _SUPERSEDED.match(body):
            # A thread called execve: its result is reported under the leader's PID.
            if entry := pending.pop(int(superseded[1]), None):
                pending[pid] = entry
            continue
        if resumed := _RESUMED.match(body):
            entry = pending.pop(pid, None)
            if not entry or not entry[1].startswith(resumed[1] + "("):
                continue
            time, body = entry[0], entry[1] + resumed[2]
        if body.endswith(_UNFINISHED):
            pending[pid] = (time, body.removesuffix(_UNFINISHED))
        else:
            add(time, pid, body)
    for pid, (time, body) in pending.items():
        add(time, pid, body + ") = ?")
    calls.sort(key=lambda call: call.time)
    return calls


def _relations(calls: list[_Call]) -> tuple[dict[int, int], dict[int, int]]:
    """Return (thread -> creator, child process -> creator)."""
    threads: dict[int, int] = {}
    parents: dict[int, int] = {}
    for call in calls:
        if call.name not in _CLONES or not call.value.isdigit() or call.value == "0":
            continue
        translated = _TRANSLATED.match(call.result)
        child = int(translated[1] if translated else call.value)
        is_thread = any("CLONE_THREAD" in arg for arg in call.args)
        (threads if is_thread else parents)[child] = call.pid
    return threads, parents


def _process_id(pid: int, threads: dict[int, int]) -> int:
    seen: set[int] = set()
    while pid in threads and pid not in seen:
        seen.add(pid)
        pid = threads[pid]
    return pid


def _is_payload_exec(call: _Call) -> bool:
    if call.name not in ("execve", "execveat") or call.value != "0":
        return False
    path = _bytes(call.args[0 if call.name == "execve" else 1])
    return posixpath.basename(path) != b"bwrap"


class _Builder:
    def __init__(self, root: int, parents: dict[int, int]) -> None:
        self.trace = Trace(root_pid=root)
        self.parents = parents
        self.hosts: dict[str, str] = {}
        self.cwds: dict[int, str] = {}

    def process(self, pid: int, time: float) -> Process:
        if found := self.trace.processes.get(pid):
            return found
        ppid = None if pid == self.trace.root_pid else self.parents.get(pid)
        parent = self.trace.processes.get(ppid) if ppid is not None else None
        if ppid in self.cwds:
            self.cwds[pid] = self.cwds[ppid]
        process = Process(pid, ppid, list(parent.argv) if parent else [], time)
        self.trace.processes[pid] = process
        return process

    def add(self, call: _Call, pid: int) -> None:
        process = self.process(pid, call.time)
        for arg in call.args:
            if arg.startswith("AT_FDCWD<"):
                self.cwds[pid] = _annotation_path(arg)
        name = call.name
        if name in _CLONES:
            translated = _TRANSLATED.match(call.result)
            child = int(translated[1]) if translated else int(call.value)
            if child > 0 and self.parents.get(child) is not None:
                self.process(child, call.time)
        elif name in ("execve", "execveat"):
            self.exec(call, process)
        elif name in ("open", "openat", "openat2", "creat"):
            self.open(call, pid)
        elif name in _DESTINATIONS:
            self.destination(call, pid)
        elif name in ("chdir", "fchdir") and call.value == "0":
            if name == "chdir":
                self.cwds[pid] = self.resolve(pid, None, call.args[0])
            else:
                self.cwds[pid] = _annotation_path(call.args[0])
        elif name == "connect":
            self.connect(call, pid)
        elif name in _SENDS or name in _RECEIVES or name == "read":
            self.transfer(call, pid)

    def exec(self, call: _Call, process: Process) -> None:
        if call.value != "0":
            return
        items = _group(call.args[1 if call.name == "execve" else 2])
        argv = tuple(_text(_bytes(item)) for item in items if item.startswith('"'))
        process.argv = list(argv)
        self.trace.execs.append(Exec(call.time, process.pid, process.ppid, argv))

    def resolve(self, pid: int, dirfd: str | None, argument: str) -> str:
        path = _text(_bytes(argument))
        base = _annotation_path(dirfd) if dirfd else self.cwds.get(pid, "")
        return _join(base, path)

    def open(self, call: _Call, pid: int) -> None:
        args = call.args
        at = call.name in ("openat", "openat2")
        dirfd, path = (args[0], args[1]) if at else (None, args[0])
        if not path.startswith('"'):
            return
        if call.name == "creat":
            flags = {"O_CREAT", "O_WRONLY"}
        else:
            raw = args[2 if at else 1]
            if call.name == "openat2":
                raw = _fields(raw).get("flags", "")
            flags = set(raw.split("|"))
        ok = call.value.isdigit()
        resolved = _annotation_path(call.annotation) if ok else ""
        self.trace.opens.append(
            FileOpen(
                call.time,
                pid,
                resolved or self.resolve(pid, dirfd, path),
                bool(flags & _WRITE_FLAGS),
                "O_DIRECTORY" in flags,
                ok,
                "O_WRONLY" not in flags,
            )
        )

    def destination(self, call: _Call, pid: int) -> None:
        if call.value != "0":
            return
        dirfd_index, path_index = _DESTINATIONS[call.name]
        dirfd = None if dirfd_index is None else call.args[dirfd_index]
        path = self.resolve(pid, dirfd, call.args[path_index])
        self.trace.opens.append(FileOpen(call.time, pid, path, True, False, True, False))
        if not call.name.startswith("symlink"):
            source_dirfd = None if dirfd_index is None else call.args[0]
            source = self.resolve(pid, source_dirfd, call.args[path_index - (1 if dirfd_index is None else 2)])
            self.trace.moves.append(Move(call.time, pid, source, path))

    def connect(self, call: _Call, pid: int) -> None:
        if call.value == "-1" and call.error not in _ATTEMPTS:
            return
        target = _sockaddr(call.args[1])
        if not target or target[1] in (0, 53):
            return
        # Connecting a UDP socket sends nothing. The C library does it to rank addresses.
        socket = _SOCKET.match(call.args[0])
        if not socket or socket[1].startswith("TCP"):
            self.contacted(call.time, pid, *target)

    def contacted(self, time: float, pid: int, address: str, port: int) -> None:
        self.trace.connects.append(Connect(time, pid, address, port, self.hosts.get(address)))

    def transfer(self, call: _Call, pid: int) -> None:
        socket = _SOCKET.match(call.args[0])
        if not socket or (call.value == "-1" and call.error != "EINPROGRESS"):
            return
        protocol, endpoints = socket.groups()
        peer = endpoints.partition("->")[2]
        receiving = call.name in _RECEIVES or call.name == "read"
        for data, name in _messages(call):
            target = _sockaddr(name)
            dest = _endpoint(*target) if target else peer
            if dest.endswith(":53"):
                if protocol.startswith("TCP"):
                    data = data[2:]
                self.dns(call.time, pid, data, receiving)
            elif call.name in _SENDS and data:
                self.trace.sends.append(Send(call.time, pid, data, dest))
                address, _, port = dest.rpartition(":")
                if protocol.startswith("UDP") and port.isdigit():
                    self.contacted(call.time, pid, _address(address.strip("[]")), int(port))

    def dns(self, time: float, pid: int, data: bytes, receiving: bool) -> None:
        message = _dns(data)
        if not message:
            return
        response, name, addresses = message
        if receiving and response:
            self.hosts.update(dict.fromkeys(addresses, name))
        elif not receiving and not response:
            self.trace.dns_queries.append((time, pid, name))


def parse(lines: Iterable[str]) -> Trace:
    calls = _calls(lines)
    threads, parents = _relations(calls)
    parents = {
        child: _process_id(parent, threads) for child, parent in parents.items()
    }
    root_call = next((call for call in calls if _is_payload_exec(call)), None)
    if not root_call:
        return Trace()
    root = _process_id(root_call.pid, threads)

    # The sandbox's own processes keep running after the payload starts.
    outside: set[int] = set()
    ancestor = parents.get(root)
    while ancestor is not None and ancestor not in outside:
        outside.add(ancestor)
        ancestor = parents.get(ancestor)

    builder = _Builder(root, parents)
    for call in calls:
        pid = _process_id(call.pid, threads)
        if call.time < root_call.time or pid in outside:
            continue
        try:
            builder.add(call, pid)
        except (ValueError, IndexError, KeyError, StopIteration, OverflowError):
            continue  # malformed line: traced programs must not be able to stop the report
    return builder.trace
