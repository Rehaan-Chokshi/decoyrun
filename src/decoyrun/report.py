"""Render a Report. Every string from the traced command is escaped before output."""

import json
import unicodedata
from dataclasses import asdict

from .analyze import Host, Report

CAVEAT = "This run showed no credential theft. That is not proof the code is safe."
COLORS = {"critical": "\x1b[1;31m", "high": "\x1b[31m", "medium": "\x1b[33m"}
RESET = "\x1b[0m"
# Controls, format characters (bidi overrides, zero width), surrogates, line and paragraph separators.
UNSAFE_CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}
MARKDOWN = str.maketrans({c: f"&#{ord(c)};" for c in "&<>`|[]*_~\\"})


def _escape(text: str) -> str:
    def one(char: str) -> str:
        if unicodedata.category(char) not in UNSAFE_CATEGORIES:
            return char
        code = ord(char)
        if code <= 0xFF:
            return f"\\x{code:02x}"
        return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"

    return "".join(map(one, text))


def _markdown(text: str) -> str:
    return _escape(text).translate(MARKDOWN)


def _verdict(report: Report) -> str:
    count = len(report.findings)
    if count:
        return f"{count} finding{'s' if count != 1 else ''}"
    if report.reads:
        return "No findings: decoys were read only by the tool you ran"
    return "No decoy was touched"


def _host(host: Host) -> str:
    if host.port is None:
        return f"{host.name} (looked up only)"
    if host.name:
        return f"{host.name} ({host.address}) port {host.port}"
    return f"{host.address} port {host.port}"


def _programs(report: Report) -> str:
    total = sum(count for _, count in report.programs)
    return f"Programs executed: {total}"


def render_text(report: Report, color: bool) -> str:
    lines = [_verdict(report)]
    if not report.findings:
        lines.append(CAVEAT)
    if report.exit_code:
        lines.append(f"The command exited with code {report.exit_code}; the run may be incomplete.")
    for finding in report.findings:
        label = finding.severity.upper()
        if color:
            label = f"{COLORS[finding.severity]}{label}{RESET}"
        technique = f" [{finding.technique}]" if finding.technique else ""
        lines += ["", f"{label} {_escape(finding.title)}{technique}", f"  {_escape(finding.detail)}"]
        lines += [f"  {'  ' * depth}-> {_escape(link)}" for depth, link in enumerate(finding.chain)]
    if report.hosts:
        lines += ["", "Hosts:", *(f"  {_escape(_host(host))}" for host in report.hosts)]
    lines += ["", _programs(report)]
    return "\n".join(lines)


def _escape_all(value: object) -> object:
    if isinstance(value, str):
        return _escape(value)
    if isinstance(value, dict):
        return {_escape(key): _escape_all(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_escape_all(item) for item in value]
    return value


def render_json(report: Report) -> str:
    return json.dumps(_escape_all(asdict(report)), indent=2)


def render_markdown(report: Report) -> str:
    lines = [f"## {_verdict(report)}"]
    if not report.findings:
        lines += ["", CAVEAT]
    lines += ["", f"Command: {_markdown(' '.join(report.command))} (exit code {report.exit_code})"]
    for finding in report.findings:
        technique = f" ({_markdown(finding.technique)})" if finding.technique else ""
        lines += [
            "",
            f"### {finding.severity.upper()}: {_markdown(finding.title)}{technique}",
            "",
            _markdown(finding.detail),
            "",
            *(f"{number}. {_markdown(link)}" for number, link in enumerate(finding.chain, 1)),
        ]
    if report.hosts:
        lines += ["", "### Hosts", "", *(f"- {_markdown(_host(host))}" for host in report.hosts)]
    lines += ["", _programs(report)]
    return "\n".join(lines)
