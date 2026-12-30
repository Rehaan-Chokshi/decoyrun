"""Command line entry point."""

import argparse
import os
import sys
import tempfile
from pathlib import Path

from . import __version__, decoys, demo, report, sandbox
from .analyze import Report, analyze
from .trace import parse

CLEAN, FINDINGS, ERROR, COMMAND_FAILED = 0, 1, 2, 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="decoyrun",
        usage="decoyrun [options] -- command [args ...]\n       decoyrun [options] demo",
        description="Run a command in a sandbox full of decoy credentials and report what it touched.",
        epilog="Exit codes: 0 nothing found, 1 findings, 2 decoyrun failed, 3 the command failed.",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    parser.add_argument("--write", action="store_true",
                        help="use the real project directory instead of a temporary copy")
    parser.add_argument("--no-net", action="store_true", help="run without network access")
    parser.add_argument("--allow-host", action="append", metavar="PATTERN",
                        help="report hosts that match no pattern, e.g. '*.npmjs.org' (repeatable)")
    parser.add_argument("--ro", action="append", default=[], type=Path, metavar="DIR",
                        help="also show this directory to the command, read-only (repeatable)")
    parser.add_argument("--timeout", type=float, metavar="SECONDS", help="stop the command after this long")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--output", type=Path, metavar="FILE", help="write the report to a file")
    parser.add_argument("--keep-trace", type=Path, metavar="FILE", help="save the raw strace log")
    parser.add_argument("--version", action="version", version=f"decoyrun {__version__}")
    return parser


def execute(command: list[str], options: argparse.Namespace) -> Report:
    project = Path.cwd()
    is_demo = command == ["demo"]
    if options.write and project == Path.home():
        raise sandbox.SandboxError("refusing to expose your real home directory with --write")
    with tempfile.TemporaryDirectory(prefix="decoyrun-") as directory:
        base = Path(directory)
        home, work, log = base / "home", base / "work", base / "trace.log"
        home.mkdir(mode=0o700)
        planted = decoys.plant(home)
        environment = decoys.environment()
        if is_demo:
            work.mkdir()
            (work / "install.py").write_text(demo.SCRIPT)
            command = ["python3", "install.py"]
        elif options.write:
            work = project
        elif project == Path.home():
            work.mkdir()  # copying a whole home directory would expose real credentials
        else:
            sandbox.copy_project(project, work)
        box = sandbox.Sandbox(
            home, work, not options.no_net, environment, [path.resolve() for path in options.ro]
        )
        exit_code = sandbox.run(box, command, log, options.timeout)
        with log.open(encoding="utf-8", errors="replace") as lines:
            trace = parse(lines)
        if options.keep_trace:
            options.keep_trace.write_bytes(log.read_bytes())
        if trace.root_pid is None:
            raise sandbox.SandboxError(
                f"the sandbox or the command did not start (exit code {exit_code}); see the message above"
            )
        return analyze(
            trace, planted, sandbox.HOME, command, exit_code, environment, options.allow_host, sandbox.WORK
        )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    options = parser.parse_args(argv)
    command = options.command[1:] if options.command[:1] == ["--"] else options.command
    if not command:
        parser.error("no command given, try: decoyrun demo")
    try:
        result = execute(command, options)
        color = options.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        if options.format == "json":
            text = report.render_json(result)
        elif options.format == "markdown":
            text = report.render_markdown(result)
        else:
            text = report.render_text(result, color)
        if options.output:
            options.output.write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
    except (sandbox.SandboxError, OSError) as error:
        print(f"decoyrun: {error}", file=sys.stderr)
        return ERROR
    if result.findings:
        return FINDINGS
    return COMMAND_FAILED if result.exit_code else CLEAN
