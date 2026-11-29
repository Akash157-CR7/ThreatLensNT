"""Plain-text tables for the command-line tools."""

import unicodedata
from collections.abc import Sequence

MAX_CELL = 80


def printable(value: object, limit: int = MAX_CELL) -> str:
    """Render a value safely for a terminal.

    Control characters are replaced (stored text must never be able to send escape
    codes to the operator's terminal), and long values are shortened with "…".
    """
    text = "" if value is None else str(value)
    text = "".join("?" if unicodedata.category(ch).startswith("C") else ch for ch in text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def format_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    """Left-aligned columns, sized to fit their widest cell."""
    cells = [[printable(cell) for cell in row] for row in rows]
    widths = [max([len(h), *(len(row[i]) for row in cells)]) for i, h in enumerate(headers)]

    def line(values: Sequence[str]) -> str:
        return "  ".join(v.ljust(w) for v, w in zip(values, widths, strict=True)).rstrip()

    return "\n".join([line(headers), line(["-" * w for w in widths]), *map(line, cells)])
