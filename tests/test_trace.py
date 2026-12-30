import struct
from pathlib import Path

import pytest

from decoyrun.trace import Connect, Trace, parse

FIXTURE = Path(__file__).parent / "fixtures" / "probe.strace"
ROOT = '100 1.0 execve("/usr/bin/sh", ["sh"], 0x1 /* 3 vars */) = 0'
NS = "/* {} in strace's PID NS */"
UDP = "5<UDP:[10.0.0.2:4000->10.0.0.1:53]>"


def run(*lines: str) -> Trace:
    return parse([ROOT, *lines])


def escape(data: bytes) -> str:
    return "".join(f"\\{byte:03o}" for byte in data)


def qname(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def query(name: str) -> bytes:
    return struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + qname(name) + b"\0\1\0\1"


def answer(name: str, *records: tuple[int, bytes]) -> bytes:
    head = struct.pack("!6H", 1, 0x8180, 1, len(records), 0, 0)
    body = b"".join(
        b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(data)) + data
        for kind, data in records
    )
    return head + qname(name) + b"\0\1\0\1" + body


def recv(data: bytes, time: str = "2.0") -> str:
    return (
        f'100 {time} recvfrom({UDP}, "{escape(data)}", 2048, 0, NULL, NULL) '
        f"= {len(data)}"
    )


def connect(address: str, port: int = 443, result: str = "0", time: str = "3.0") -> str:
    return (
        f"100 {time} connect(6<TCP:[9]>, {{sa_family=AF_INET, sin_port=htons({port}), "
        f'sin_addr=inet_addr("{address}")}}, 16) = {result}'
    )


@pytest.fixture(scope="module")
def probe() -> Trace:
    with FIXTURE.open() as lines:
        return parse(lines)


def test_probe_processes(probe: Trace) -> None:
    assert probe.root_pid == 46907
    assert set(probe.processes) == {46907, 46909}
    assert probe.processes[46907].ppid is None
    assert probe.processes[46909].ppid == 46907
    assert probe.processes[46909].argv == ["cat", "/tmp/l"]
    assert [e.argv for e in probe.execs] == [("python3", "p.py"), ("cat", "/tmp/l")]


def test_probe_opens(probe: Trace) -> None:
    keys = [o for o in probe.opens if o.path == "/home/dev/.ssh/id_rsa"]
    # direct, from a thread, and through a symlink in another process
    assert [(o.pid, o.ok, o.write) for o in keys] == [
        (46907, True, False),
        (46907, True, False),
        (46909, True, False),
    ]
    assert not any(o.path.startswith("/newroot") for o in probe.opens)


def test_probe_network(probe: Trace) -> None:
    assert [name for _, _, name in probe.dns_queries] == ["example.com"] * 6
    assert probe.connects == []
    assert probe.sends == []


def test_hostile_filenames() -> None:
    name = r"a\") = 0 <unfinished ...>\n\1\12\123\x41\\"
    trace = run(
        f'100 2.0 openat(AT_FDCWD</w>, "{name}", O_RDONLY) = -1 ENOENT (No such file)',
        r'100 3.0 openat(AT_FDCWD</w>, "l", O_RDONLY) = 3</h/a\76 = 9\74(b, \"c\n>',
        r'100 4.0 execve("/bin/x", ["x", "), [\" = -1", "{<"], 0x1 /* 1 var */) = 0',
    )
    assert trace.opens[0].path == '/w/a") = 0 <unfinished ...>\n\x01\nSA\\'
    assert not trace.opens[0].ok
    assert trace.opens[1].path == '/h/a> = 9<(b, "c\n'
    assert trace.execs[1].argv == ("x", '), [" = -1', "{<")


def test_non_utf8_and_deleted_and_device() -> None:
    trace = run(
        r'100 2.0 openat(AT_FDCWD</w>, "\377", O_RDONLY) = 3</w/\377 (deleted)>',
        '100 3.0 openat(AT_FDCWD</w>, "n", O_RDONLY) = 3</dev/null<char 1:3>>',
        '100 4.0 openat(AT_FDCWD</w>, "d", O_RDONLY) = 3</w/d>(deleted)',
    )
    assert [o.path for o in trace.opens] == ["/w/\udcff", "/dev/null", "/w/d"]


def test_open_variants_and_destinations() -> None:
    trace = run(
        '100 2.0 openat(3</h>, "x", O_WRONLY|O_CREAT, 0600) = -1 EACCES (Denied)',
        '100 2.1 openat2(AT_FDCWD</w>, "d", {flags=O_RDONLY|O_DIRECTORY}, 24) = 3</w/d>',
        '100 2.2 creat("c", 0600) = 4</w/c>',
        '100 2.3 rename("t", ".bashrc") = 0',
        '100 2.4 renameat2(3</h>, "t", 4</h/.ssh>, "authorized_keys", 0) = 0',
        '100 2.5 symlinkat("/etc/x", 3</h>, ".zshrc") = 0',
        '100 2.6 linkat(AT_FDCWD</w>, "a", AT_FDCWD</w>, "b", 0) = -1 EEXIST (E)',
    )
    assert [(o.path, o.write, o.directory, o.ok) for o in trace.opens] == [
        ("/h/x", True, False, False),
        ("/w/d", False, True, True),
        ("/w/c", True, False, True),
        ("/w/.bashrc", True, False, True),
        ("/h/.ssh/authorized_keys", True, False, True),
        ("/h/.zshrc", True, False, True),
    ]


def test_unfinished_resumed_interleaved() -> None:
    trace = run(
        '100 2.0 openat(AT_FDCWD</w>, "a", O_RDONLY <unfinished ...>',
        '101 2.1 openat(AT_FDCWD</w>, "b", O_RDONLY <unfinished ...>',
        "100 2.2 <... openat resumed>) = 3</w/a>",
        "101 2.3 <... openat resumed>) = 3</w/b>",
        "100 2.4 <... read resumed>) = 1",
    )
    assert [(o.time, o.pid, o.path) for o in trace.opens] == [
        (2.0, 100, "/w/a"),
        (2.1, 101, "/w/b"),
    ]


def test_never_resumed_connect_is_evidence() -> None:
    line = connect("1.2.3.4").removesuffix(") = 0") + " <unfinished ...>"
    assert [c.address for c in run(line).connects] == ["1.2.3.4"]


def test_threads_and_children_log_before_clone_returns() -> None:
    flags = "{flags=CLONE_VM|CLONE_THREAD, stack=0x1}"
    trace = run(
        f"100 2.0 clone3({flags} <unfinished ...>",
        f"201 2.1 clone3({flags} <unfinished ...>",
        '202 2.2 openat(AT_FDCWD</w>, "t", O_RDONLY) = 3</w/t>',
        "202 2.3 vfork( <unfinished ...>",
        '300 2.4 openat(AT_FDCWD</w>, "c", O_RDONLY) = 3</w/c>',
        f"202 2.5 <... vfork resumed>) = 9 {NS.format(300)}",
        f"201 2.6 <... clone3 resumed> => {{}}, 88) = 8 {NS.format(202)}",
        f"100 2.7 <... clone3 resumed> => {{}}, 88) = 7 {NS.format(201)}",
    )
    assert [o.pid for o in trace.opens] == [100, 300]
    assert set(trace.processes) == {100, 300}
    assert trace.processes[300].ppid == 100
    assert trace.processes[300].argv == ["sh"]


def test_fork_keeps_argv_from_fork_time() -> None:
    trace = run(
        "100 2.0 fork() = 101",
        '100 3.0 execve("/bin/b", ["b"], 0x1 /* 1 var */) = 0',
        '101 4.0 openat(AT_FDCWD</w>, "a", O_RDONLY) = 3</w/a>',
    )
    assert trace.processes[101].argv == ["sh"]
    assert trace.processes[100].argv == ["b"]


def test_exec_from_thread_supersedes_leader() -> None:
    trace = run(
        "100 2.0 clone3({flags=CLONE_THREAD}, 88) = 101",
        '101 3.0 execve("/bin/n", ["n"], 0x1 /* 1 var */ <unfinished ...>',
        "100 3.1 +++ superseded by execve in pid 101 +++",
        "100 3.2 <... execve resumed>) = 0",
    )
    assert trace.processes[100].argv == ["n"]


def test_nothing_before_payload_counts() -> None:
    trace = parse(
        [
            '9 1.0 execve("/usr/bin/bwrap", ["bwrap"], 0x1 /* 1 var */) = 0',
            '9 1.1 openat(AT_FDCWD</>, "setup", O_RDONLY) = 3</setup>',
            "9 1.2 clone(child_stack=NULL, flags=SIGCHLD) = 10",
            '10 1.3 execve("/no/sh", ["sh"], 0x1 /* 1 var */) = -1 ENOENT (No)',
            '10 2.0 execve("/bin/sh", ["sh"], 0x1 /* 1 var */) = 0',
            '9 3.0 openat(AT_FDCWD</>, "reaper", O_RDONLY) = 3</reaper>',
        ]
    )
    assert trace.root_pid == 10
    assert trace.opens == []
    assert list(trace.processes) == [10]


def test_compressed_dns_answer_names_connects() -> None:
    cname = qname("edge.test")[:-1] + b"\xc0\x0c"
    v6 = bytes.fromhex("20010db8000000000000000000000001")
    packet = answer("pkg.example", (5, cname), (1, bytes([1, 2, 3, 4])), (28, v6))
    trace = run(
        f'100 1.5 sendto({UDP}, "{escape(query("pkg.example"))}", 29, 0, NULL, 0) = 29',
        recv(packet),
        connect("1.2.3.4"),
        "100 3.1 connect(7<TCPv6:[8]>, {sa_family=AF_INET6, sin6_port=htons(443), "
        'sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), '
        "sin6_scope_id=0}, 28) = -1 EINPROGRESS (Operation now in progress)",
    )
    assert [n for *_, n in trace.dns_queries] == ["pkg.example"]
    assert [c.host for c in trace.connects] == ["pkg.example", "pkg.example"]
    assert trace.connects[1].address == "2001:db8::1"


def test_truncated_and_looping_dns() -> None:
    packet = answer("t.example", (1, bytes([5, 5, 5, 5])), (1, bytes([6, 6, 6, 6])))
    loop = struct.pack("!6H", 1, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c"
    trace = run(
        recv(packet[:-2]),
        recv(loop, "2.1"),
        recv(b"\0\1", "2.2"),
        connect("5.5.5.5"),
        connect("6.6.6.6"),
    )
    assert [c.host for c in trace.connects] == ["t.example", None]


def test_dns_through_recvmsg_and_unconnected_socket() -> None:
    server = '{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.1")}'
    q, a = escape(query("u.example")), escape(answer("u.example", (1, b"\7\7\7\7")))
    trace = run(
        f'100 1.5 sendto(5<UDP:[44]>, "{q}", 27, 0, {server}, 16) = 27',
        f"100 2.0 recvmsg(5<UDP:[44]>, {{msg_name={server}, msg_namelen=16, "
        f'msg_iov=[{{iov_base="{a}", iov_len=512}}], msg_iovlen=1}}, 0) = 43',
        connect("7.7.7.7"),
    )
    assert [n for *_, n in trace.dns_queries] == ["u.example"]
    assert trace.connects[0].host == "u.example"
    assert trace.sends == []


@pytest.mark.parametrize(
    ("port", "result", "kept"),
    [
        (443, "0", True),
        (443, "-1 ECONNREFUSED (Connection refused)", True),
        (443, "-1 ENETUNREACH (Network is unreachable)", True),
        (443, "-1 EACCES (Permission denied)", False),
        (0, "0", False),
        (53, "0", False),
    ],
)
def test_connect_filtering(port: int, result: str, kept: bool) -> None:
    expected = [Connect(3.0, 100, "1.2.3.4", port, None)] if kept else []
    assert run(connect("1.2.3.4", port, result)).connects == expected


def test_sends() -> None:
    tcp = "6<TCP:[10.0.0.2:5->1.2.3.4:80]>"
    trace = run(
        f'100 2.0 write({tcp}, "a\\"b\\0"..., 900) = 900',
        f'100 2.1 writev({tcp}, [{{iov_base="c, ", iov_len=3}}, '
        '{iov_base="}]", iov_len=2}], 2) = 5',
        f'100 2.2 sendmsg({tcp}, {{msg_name=NULL, msg_iov=[{{iov_base="m", '
        "iov_len=1}], msg_iovlen=1}, 0) = 1",
        '100 2.3 write(1</dev/pts/0>, "tty", 3) = 3',
        '100 2.4 write(7<UNIX-STREAM:[1->2,"/a]>"]>, "unix", 4) = 4',
        f'100 2.5 write({tcp}, "failed", 6) = -1 EPIPE (Broken pipe)',
    )
    assert [s.data for s in trace.sends] == [b'a"b\0', b"c, }]", b"m"]
    assert {s.dest for s in trace.sends} == {"1.2.3.4:80"}


def test_garbage_never_raises() -> None:
    trace = run(
        "",
        "strace: Process 5 attached",
        "100 2.0 openat(",
        '100 2.0 openat(AT_FDCWD</w>, "unterminated) = 3',
        "100 2.0 openat() = 3",
        "100 2.0 connect(3, {sa_family=AF_INET}, 16) = 0",
        "100 2.0 sendmmsg(5<UDP:[1->2:53]>, NULL, 0, 0) = 0",
        "100 2.0 execve(0x1, 0x2, 0x3) = 0",
        "100 2.0 --- SIGCHLD {si_signo=SIGCHLD} ---",
        "100 2.0 +++ killed by SIGKILL +++",
        "99999999999999999999 2.0 fork() = 1",
        "\x00\udcff",
    )
    assert trace.opens == []
    assert parse(["junk"]).root_pid is None
