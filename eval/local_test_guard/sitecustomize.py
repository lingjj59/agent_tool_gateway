"""Inherited local-test guard: deny VCS process execution before the OS starts it."""
import os
import shlex
import sys


def _is_vcs_binary(value):
    return isinstance(value, (str, bytes, os.PathLike)) and os.fsdecode(os.path.basename(value)).lower() in {"git", "git.exe"}


def _guard(event, args):
    denied = False
    if event == "subprocess.Popen":
        executable, argv = args[:2]
        denied = _is_vcs_binary(executable) or (isinstance(argv, (tuple, list)) and bool(argv) and _is_vcs_binary(argv[0]))
    elif event in {"os.exec", "os.posix_spawn"}:
        denied = _is_vcs_binary(args[0])
    elif event == "os.system":
        denied = any(_is_vcs_binary(part) for part in shlex.split(os.fsdecode(args[0])))
    if denied:
        log = os.environ.get("LOCAL_TEST_VCS_BLOCK_LOG")
        if log:
            fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, b"VCS process blocked before execution\n")
            finally:
                os.close(fd)
        raise PermissionError("VCS execution disabled for local-only verification")


sys.addaudithook(_guard)
