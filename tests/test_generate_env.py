"""Tests for scripts/generate_env.py (placeholder passwords get replaced)."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("generate_env", ROOT / "scripts" / "generate_env.py")
generate_env = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(generate_env)  # type: ignore[union-attr]


def test_placeholders_replaced_with_random_values() -> None:
    example = (
        "# DB_APP_PASSWORD=change-me in a comment\n"
        "DB_NAME=threatlens\n"
        "DB_APP_PASSWORD=change-me-app\n"
    )
    first = generate_env.render(example)
    second = generate_env.render(example)
    assert "DB_NAME=threatlens" in first
    assert "# DB_APP_PASSWORD=change-me in a comment" in first  # comments untouched
    assert "DB_APP_PASSWORD=change-me-app" not in first
    assert first != second  # random each time


def test_real_example_file_has_no_placeholders_left() -> None:
    rendered = generate_env.render((ROOT / ".env.example").read_text(encoding="utf-8"))
    values = [line.partition("=")[2] for line in rendered.splitlines() if not line.startswith("#")]
    assert not any(v.startswith("change-me") for v in values)


def test_main_writes_private_file_and_refuses_overwrite(tmp_path, monkeypatch) -> None:
    (tmp_path / ".env.example").write_text("DB_APP_PASSWORD=change-me\n", encoding="utf-8")
    monkeypatch.setattr(generate_env, "EXAMPLE", tmp_path / ".env.example")
    monkeypatch.setattr(generate_env, "TARGET", tmp_path / ".env")

    assert generate_env.main() == 0
    assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o600
    assert generate_env.main() == 1  # second run must not overwrite
