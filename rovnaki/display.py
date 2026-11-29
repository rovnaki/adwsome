"""Small dependency-free terminal output helpers."""

from __future__ import annotations

import base64
import json
import os
import sys
import uuid
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone

_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
_CODES = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
}


def c(text: object, *styles: str) -> str:
    if not _COLOR:
        return str(text)
    prefix = "".join(_CODES.get(s, "") for s in styles)
    return f"{prefix}{text}{_CODES['reset']}"


def banner() -> None:
    print(
        c("rovnaki", "bold", "cyan")
        + c("  ADWS Swiss-army knife ", "dim")
        + c("(Soaphound + sopa + SOAPy)", "dim"),
        flush=True,
    )


def info(msg: str) -> None:
    print(f"{c('[*]', 'blue')} {msg}")


def success(msg: str) -> None:
    print(f"{c('[+]', 'green')} {msg}")


def warn(msg: str) -> None:
    print(f"{c('[!]', 'yellow')} {msg}")


def error(msg: str) -> None:
    print(f"{c('[-]', 'red')} {msg}", file=sys.stderr)


def debug(msg: str) -> None:
    if os.environ.get("ADWSOME_DEBUG"):
        print(f"{c('[d]', 'dim')} {msg}", file=sys.stderr)


def table(headers: Sequence[str], rows: Iterable[Sequence[object]], *, empty: str = "") -> None:
    rows = [[str(v) for v in row] for row in rows]
    if not rows:
        if empty:
            info(empty)
        return
    widths = [len(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row[: len(widths)]):
            widths[i] = min(max(widths[i], len(value)), 60)
    header = "  ".join(c(h.ljust(widths[i]), "bold") for i, h in enumerate(headers))
    print(header)
    print("  ".join("-" * w for w in widths))
    for row in rows:
        cells = []
        for i, value in enumerate(row[: len(widths)]):
            if len(value) > widths[i]:
                value = value[: max(0, widths[i] - 1)] + "\u2026"
            cells.append(value.ljust(widths[i]))
        print("  ".join(cells))


def json_default(value: object) -> object:
    if isinstance(value, (bytes, bytearray)):
        return base64.b64encode(bytes(value)).decode()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def print_json(data: object) -> None:
    print(json.dumps(data, indent=2, default=json_default, ensure_ascii=False))


def now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")


def sid_to_str(data: bytes | str) -> str:
    if isinstance(data, str):
        return data
    if len(data) < 8:
        return base64.b64encode(data).decode()
    revision = data[0]
    count = data[1]
    authority = int.from_bytes(data[2:8], "big")
    subs = [
        int.from_bytes(data[8 + i * 4 : 12 + i * 4], "little") for i in range(count)
    ]
    return f"S-{revision}-{authority}-" + "-".join(str(s) for s in subs)


def guid_to_str(data: bytes) -> str:
    if len(data) == 16:
        return str(uuid.UUID(bytes_le=data))
    return base64.b64encode(data).decode()


def format_attr(name: str, value: object) -> str:
    key = name.lower()
    if isinstance(value, (bytes, bytearray)):
        if key == "objectsid":
            return sid_to_str(bytes(value))
        if key in ("objectguid", "msds-keycredentiallink"):
            if key == "objectguid":
                return guid_to_str(bytes(value))
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return base64.b64encode(bytes(value)).decode()
    return str(value)


def filetime_to_iso(value: object) -> str:
    try:
        ft = int(value)
    except (TypeError, ValueError):
        return str(value)
    if ft <= 0:
        return ""
    try:
        return datetime.fromtimestamp(
            (ft - 116444736000000000) / 10_000_000, tz=timezone.utc
        ).isoformat()
    except (OverflowError, OSError, ValueError):
        return str(value)
