"""Helpers for private files."""
import os
import threading

from osint_os.core.fsutil import private_umask


def _umask() -> int:
    now = os.umask(0o077)
    os.umask(now)
    return now


def test_two_threads_share_the_private_umask():
    """The first one to finish must not open the files of the second, the last one restores."""
    before = os.umask(0o022)
    inside, leave, seen = threading.Event(), threading.Event(), []

    def second() -> None:
        with private_umask():
            inside.set()
            leave.wait(10)
            seen.append(_umask())

    try:
        t = threading.Thread(target=second)
        with private_umask():
            t.start()
            assert inside.wait(10)
        leave.set()
        t.join(10)
        assert seen == [0o077]
        assert _umask() == 0o022
    finally:
        os.umask(before)
