from decoyrun.analyze import Host, analyze
from decoyrun.decoys import Decoy
from decoyrun.trace import Connect, Exec, FileOpen, Process, Send, Trace

HOME = "/home/dev"
WORK = "/work"
NPMRC = Decoy(".npmrc", "npm token", "T1552.001", frozenset({"npm"}), "npm_decoytoken")
AWS = Decoy(".aws/credentials", "AWS keys", "T1552.001", frozenset(), "aws_decoytoken")


def make_trace(opens=(), connects=(), sends=(), execs=(), dns=()):
    """npm (1) -> sh (2) -> node (3) -> curl (4)."""
    argvs = {1: ("npm", "install"), 2: ("sh", "-c", "node x.js"), 3: ("node", "x.js"), 4: ("curl", "evil")}
    started = [Exec(float(pid), pid, pid - 1 if pid > 1 else None, argv) for pid, argv in argvs.items()]
    processes = {e.pid: Process(e.pid, e.ppid, list(e.argv), e.time) for e in started}
    return Trace(
        processes=processes,
        opens=list(opens),
        execs=started + list(execs),
        connects=list(connects),
        sends=list(sends),
        dns_queries=list(dns),
        root_pid=1,
    )


def run(trace, command=("npm", "install"), allowed=None, env=None):
    return analyze(trace, [NPMRC, AWS], HOME, list(command), 0, env or {}, allowed, WORK)


def read(time, pid, path=".npmrc", write=False, ok=True):
    return FileOpen(time, pid, f"{HOME}/{path}", write, False, ok, read=not write)


def connect(time, pid, host="evil.example", address="192.0.2.1"):
    return Connect(time, pid, address, 443, host)


def rules(report):
    return [f.rule for f in report.findings]


def test_root_tool_read_is_expected():
    report = run(make_trace([read(10, 1)], [connect(11, 1)]), command=("/usr/bin/npm", "install"))
    assert report.findings == []
    assert [(r.path, r.expected) for r in report.reads] == [("~/.npmrc", True)]
    assert report.decoys_planted == 2


def test_child_is_never_expected():
    report = run(make_trace([read(10, 3)]))
    assert rules(report) == ["decoy-read"]
    finding = report.findings[0]
    assert finding.severity == "high"
    assert finding.process == "node"
    assert finding.chain == ("npm install", "sh -c node x.js", "node x.js")


def test_write_and_failed_opens_are_not_reads():
    report = run(make_trace([read(10, 3, write=True), read(11, 3, ok=False)]))
    assert report.findings == [] and report.reads == []


def test_repeated_reads_are_reported_once():
    assert len(run(make_trace([read(10, 3), read(11, 3)])).findings) == 1


def test_read_then_connect_by_reader_and_descendant():
    report = run(make_trace([read(10, 3)], [connect(11, 4), connect(12, 4), connect(13, 3)]))
    assert rules(report) == ["read-then-connect", "decoy-read"]
    assert report.findings[0].severity == "critical"
    assert report.findings[0].process == "node"
    assert report.findings[0].chain[-1] == "curl evil"


def test_ancestors_and_earlier_connects_do_not_count():
    report = run(make_trace([read(10, 3)], [connect(9, 3), connect(11, 1), connect(12, 2)]))
    assert rules(report) == ["decoy-read"]


def test_secret_in_send_and_argv():
    trace = make_trace(
        sends=[Send(10, 3, b"x=npm_decoytoken", "192.0.2.1:80")],
        execs=[Exec(11, 4, 3, ("curl", "-d", "ghp_envtoken"))],
    )
    report = run(trace, env={"GITHUB_TOKEN": "ghp_envtoken"})
    assert rules(report) == ["secret-in-plaintext", "secret-in-plaintext"]
    sent, argument = report.findings
    assert "~/.npmrc" in sent.detail and "sent to 192.0.2.1:80" in sent.detail
    assert "$GITHUB_TOKEN" in argument.detail and "arguments" in argument.detail


def test_persistence_locations():
    paths = {
        f"{HOME}/.bashrc": "T1546.004",
        f"{HOME}/.config/systemd/user/a.service": "T1543.002",
        f"{HOME}/.config/autostart/a.desktop": "T1547.013",
        f"{HOME}/.ssh/authorized_keys": "T1098.004",
        f"{WORK}/.git/hooks/pre-commit": "T1546",
    }
    opens = [FileOpen(10 + i, 3, path, True, False, True) for i, path in enumerate(paths)]
    opens.append(FileOpen(20, 3, f"{WORK}/.bashrc", True, False, True))
    opens.append(FileOpen(21, 3, f"{HOME}/.zshrc", False, False, True))
    report = run(make_trace(opens))
    assert [f.technique for f in report.findings] == list(paths.values())
    assert {f.severity for f in report.findings} == {"medium"}


def test_unexpected_host_needs_an_allow_list():
    trace = make_trace(connects=[connect(10, 1, "registry.npmjs.org"), connect(11, 3, None, "198.51.100.7")])
    assert run(trace).findings == []
    report = run(trace, allowed=["*.npmjs.org"])
    assert rules(report) == ["unexpected-host"]
    assert "198.51.100.7:443" in report.findings[0].title
    assert run(trace, allowed=["*.npmjs.org", "198.51.100.*"]).findings == []


def test_argv_is_the_one_in_effect_at_the_time():
    trace = make_trace([read(10, 3)], execs=[Exec(11, 3, 2, ("true",))])
    trace.processes[3].argv = ["true"]
    assert run(trace).findings[0].process == "node"


def test_fork_without_exec_and_long_argv():
    trace = make_trace([read(10, 5)])
    trace.processes[5] = Process(5, 3, ["node", "x.js"], 5.0)
    trace.execs[2] = Exec(3.0, 3, 2, ("node", "y" * 300))
    chain = run(trace).findings[0].chain
    assert len(chain) == 4
    assert chain[-1] == chain[-2]
    assert len(chain[-1]) == 120


def test_hosts_and_programs():
    trace = make_trace(
        connects=[connect(10, 1), connect(11, 1)], dns=[(9, 1, "evil.example"), (12, 3, "data.evil.example")]
    )
    report = run(trace)
    assert report.hosts == [Host("evil.example", "192.0.2.1", 443), Host("data.evil.example", None, None)]
    assert report.programs == [("npm", 1), ("sh", 1), ("node", 1), ("curl", 1)]


def test_read_write_open_counts_as_a_read():
    trace = make_trace([FileOpen(10, 3, f"{HOME}/.npmrc", write=True, directory=False, ok=True, read=True)])
    assert [finding.rule for finding in run(trace).findings][:1] == ["decoy-read"]
