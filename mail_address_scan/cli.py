"""CLI for mail_address_scan."""

from __future__ import annotations

import os
import stat
import sys
from typing import List, Optional, Tuple

from mail_address_scan.scan import check_text

MAX_BYTES = 1048576


def _error(message: str) -> int:
    sys.stderr.write("error: " + message + "\n")
    return 2


def _read_path(path: str) -> Tuple[Optional[bytes], Optional[str]]:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "unreadable"
    if not stat.S_ISREG(st.st_mode):
        return None, "not a file"
    if st.st_size > MAX_BYTES:
        return None, "too large"
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError:
        return None, "unreadable"
    if len(data) > MAX_BYTES:
        return None, "too large"
    return data, None


def _read_stdin() -> Tuple[Optional[bytes], Optional[str]]:
    data = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        return None, "too large"
    return data, None


def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) != 1 or (argv[0].startswith("-") and argv[0] != "-"):
        return _error("expected FILE")
    target = argv[0]
    if target == "-":
        data, err = _read_stdin()
    else:
        data, err = _read_path(target)
    if err is not None:
        return _error(err)
    assert data is not None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _error("not UTF-8")
    out, code = check_text(text)
    sys.stdout.write(out)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
