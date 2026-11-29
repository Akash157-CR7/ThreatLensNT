"""Plain-text tables: aligned, and safe to print in a terminal."""

from app.cli_table import format_table, printable


def test_columns_are_aligned() -> None:
    table = format_table(["id", "name"], [(1, "Alpha"), (22, None)])
    assert table.splitlines() == ["id  name", "--  -----", "1   Alpha", "22"]


def test_control_characters_are_replaced() -> None:
    assert printable("evil\x1b[2Jname\x07") == "evil?[2Jname?"


def test_long_values_are_shortened() -> None:
    assert printable("x" * 100, limit=10) == "xxxxxxxxx…"
    assert printable("short", limit=10) == "short"
