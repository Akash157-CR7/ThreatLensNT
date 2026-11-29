"""Organisations, their assets, and the alias tables that canonicalise product names."""

from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
ALIAS_FILE = DATA_DIR / "product_aliases.toml"
DEMO_FILE = DATA_DIR / "demo_organisations.toml"
