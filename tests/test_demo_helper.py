"""Host-side demo helper: the password file and the Mailpit guard (no network)."""

import importlib.util
import stat
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "demo_helper", Path(__file__).parent.parent / "scripts" / "demo_helper.py"
)
assert SPEC and SPEC.loader
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


def test_password_file_is_private_and_kept(tmp_path: Path) -> None:
    target = tmp_path / "private" / "demo-login.txt"
    assert "Created" in helper.write_password(target, replace=False)
    first = target.read_text()
    assert len(first.strip()) >= 24
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert "keeping it" in helper.write_password(target, replace=False)
    assert target.read_text() == first
    helper.write_password(target, replace=True)
    assert target.read_text() != first
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@pytest.mark.parametrize("url", ["https://mailpit.example", "http://10.0.0.5:8025"])
def test_mailpit_must_be_local(url: str) -> None:
    with pytest.raises(SystemExit, match="this computer"):
        helper.empty_mailpit(url)
