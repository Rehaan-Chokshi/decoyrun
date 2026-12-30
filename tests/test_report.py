import json

from decoyrun.analyze import Finding, Host, Read, Report
from decoyrun.report import CAVEAT, render_json, render_markdown, render_text

EVIL = "a\x1b[2J\x07\x9b\u202e\u2066\n`|<img>[x](y)"
RAW = ("\x1b", "\x07", "\x9b", "\u202e", "\u2066")


def make_report(findings=(), reads=(), hosts=(), exit_code=0):
    return Report(["npm", "install"], exit_code, list(findings), list(hosts), [("npm", 1), ("sh", 2)], 12, list(reads))


def evil_report():
    finding = Finding("high", "decoy-read", EVIL, "T1552.001", EVIL, (EVIL, EVIL), EVIL)
    report = make_report([finding], [Read(EVIL, EVIL, (EVIL,), False)], [Host(EVIL, "192.0.2.1", 443)])
    report.command = [EVIL]
    report.programs = [(EVIL, 1)]
    return report


def test_no_control_characters_in_any_format():
    report = evil_report()
    for output in (render_text(report, False), render_json(report), render_markdown(report)):
        assert not any(char in output for char in RAW)
    assert "a\\x1b[2J\\x07\\x9b\\u202e\\u2066\\x0a" in render_text(report, False)
    assert json.loads(render_json(report))["findings"][0]["title"].startswith("a\\x1b")


def test_markdown_neutralises_syntax():
    output = render_markdown(evil_report())
    for fragment in ("`", "|", "<", "[x]"):
        assert fragment not in output


def test_color_only_when_asked():
    report = make_report([Finding("critical", "r", "t", None, "p", ("p",), "d")])
    assert "\x1b[" in render_text(report, True)
    assert "\x1b[" not in render_text(report, False)


def test_verdict_first():
    finding = Finding("high", "r", "t", None, "p", ("npm", "p"), "d")
    text = render_text(make_report([finding] * 3), False)
    assert text.splitlines()[0] == "3 findings"
    assert CAVEAT not in text
    assert "-> npm" in text and "Programs executed: 3" in text


def test_clean_verdict_has_caveat():
    for render in (lambda r: render_text(r, False), render_markdown):
        output = render(make_report())
        assert "No decoy was touched" in output and CAVEAT in output
    assert render_text(make_report(), False).splitlines()[0] == "No decoy was touched"


def test_expected_reads_are_not_called_untouched():
    text = render_text(make_report(reads=[Read("~/.npmrc", "npm", ("npm",), True)], exit_code=1), False)
    assert "No decoy was touched" not in text
    assert CAVEAT in text and "exited with code 1" in text
