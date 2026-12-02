"""Collectors: read-only facts about this machine, as plain data.

Each collector splits "run a command" from "parse its text". The parsers take
strings, so tests feed them recorded text. Every command goes through
`run_command`, which refuses anything outside a short read-only allow-list and
never lets a process environment be read (S-3).
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence

Runner = Callable[[Sequence[str], float], str | None]
"""Runs a command with a timeout and returns its text, or `None` if it failed."""

ALLOWED_PROGRAMS = frozenset(
    {"ps", "lsof", "ioreg", "sysctl", "vm_stat", "memory_pressure", "pmset"}
)
PS_ARGV: tuple[str, ...] = (
    "ps",
    "-axo",
    "pid=,ppid=,pgid=,etime=,%cpu=,rss=,time=,args=",
)
"""The only `ps` call HC2 makes. `args` is last because it holds spaces.

`comm` is left out on purpose: macOS cuts it to 16 characters, so the
executable is read from the start of `args` instead.
"""


PS_PROBE_FIELDS = "pid=,lstart=,comm="
"""The columns of the session probe: process id, start time and executable."""
PS_PROBE_ENV = {"LC_ALL": "C", "PATH": "/bin:/usr/bin"}
"""The environment the session probe runs in, so `lstart` always reads the same."""
_PID_LIST = re.compile(r"[0-9]+(,[0-9]+)*")


def ps_probe_argv(pids: Sequence[int]) -> list[str]:
    """The one other `ps` call HC2 makes: look up some processes by id."""
    return ["ps", "-p", ",".join(map(str, pids)), "-o", PS_PROBE_FIELDS]


def _is_ps_probe(argv: Sequence[str]) -> bool:
    return (
        len(argv) == 5
        and argv[1] == "-p"
        and _PID_LIST.fullmatch(argv[2]) is not None
        and argv[3] == "-o"
        and argv[4] == PS_PROBE_FIELDS
    )


def _ps_is_allowed(argv: Sequence[str]) -> bool:
    return tuple(argv) == PS_ARGV or _is_ps_probe(argv)


class UnsafeCommandError(ValueError):
    """A collector tried to run something outside the read-only allow-list."""


def assert_read_only(argv: Sequence[str]) -> None:
    """Raise `UnsafeCommandError` unless `argv` is an allowed read-only command.

    Process environments can hold tokens (`ps e`, `ps eww` and `ps -E` print
    them), so `ps` may only run as `PS_ARGV` or as the session probe
    (`ps_probe_argv`), and no command may be given `eww`.
    """
    if not argv:
        raise UnsafeCommandError("empty command")
    program = os.path.basename(argv[0])
    if program not in ALLOWED_PROGRAMS:
        raise UnsafeCommandError(f"{program} is not an allowed command")
    if program == "ps":
        if not _ps_is_allowed(argv):
            raise UnsafeCommandError("ps may only run with the fixed argument list")
        return
    for arg in argv[1:]:
        if arg == "eww":
            raise UnsafeCommandError("environment flags are never allowed")


def run_command(
    argv: Sequence[str], timeout: float, *, env: Mapping[str, str] | None = None
) -> str | None:
    """Run an allowed command without a shell and return its standard output.

    Returns `None` when the program is missing, fails to start or times out.
    A non-zero exit still returns its output, because `lsof` exits 1 when it
    finds nothing. `env` replaces the child's environment; by default it
    inherits this process's.
    """
    assert_read_only(argv)
    try:
        result = subprocess.run(
            list(argv),
            capture_output=True,
            timeout=timeout,
            check=False,
            stdin=subprocess.DEVNULL,
            env=None if env is None else dict(env),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.decode("utf-8", errors="replace")
