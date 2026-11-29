"""Validation for inventory and alias files (TOML), using pydantic.

A file is checked completely before anything touches the database, and every
problem is reported with its location, e.g.
    organisation[2].asset[1].category: Input should be 'os', 'office', ...
"""

import tomllib
import unicodedata
from pathlib import Path
from typing import Annotated, Any, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    ValidationError,
    model_validator,
)

from app.inventory.aliases import AliasTable
from app.inventory.normalise import normalise
from app.models import AssetCategory

MAX_FILE_BYTES = 1_000_000  # an inventory is a few KB; refuse anything absurd


class InventoryFileError(Exception):
    """A file could not be read or failed validation. `problems` lists every issue."""

    def __init__(self, path: Path | str, problems: list[str]) -> None:
        super().__init__(f"{path}: {len(problems)} problem(s)")
        self.path = str(path)
        self.problems = problems


def _no_control_characters(value: str) -> str:
    """Reject invisible control characters (e.g. terminal escape codes) in any text."""
    if any(unicodedata.category(ch) == "Cc" and ch not in "\n\t" for ch in value):
        raise ValueError("must not contain control characters")
    return value


def _has_letters_or_digits(value: str) -> str:
    """A name must still say something once punctuation is removed."""
    if not normalise(value):
        raise ValueError("must contain at least one letter or digit")
    return value


Text = Annotated[str, AfterValidator(_no_control_characters)]
Name = Annotated[Text, Field(min_length=1, max_length=255), AfterValidator(_has_letters_or_digits)]


class _Strict(BaseModel):
    # forbid: a typo such as `categroy = "nas"` is an error, not silently ignored.
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)


# ---------------------------------------------------------------- inventory files


class AssetIn(_Strict):
    """One asset as written in an inventory file."""

    model_config = ConfigDict(coerce_numbers_to_str=True)  # allow `version = 11`

    vendor: Name
    product: Name
    version: Annotated[Text, Field(min_length=1, max_length=100)] | None = None
    category: AssetCategory | None = None
    notes: Annotated[Text, Field(max_length=2000)] | None = None

    def key(self) -> tuple[str, str, str]:
        """Identity within one organisation, ignoring case: (vendor, product, version)."""
        return (self.vendor.casefold(), self.product.casefold(), (self.version or "").casefold())


class OrganisationIn(_Strict):
    """One organisation and its assets."""

    name: Annotated[Text, Field(min_length=1, max_length=200)]
    sector: Annotated[Text, Field(min_length=1, max_length=100)]
    town: Annotated[Text, Field(min_length=1, max_length=100)]
    contact_email: EmailStr
    demo: bool = False
    assets: list[AssetIn] = Field(default_factory=list, alias="asset", max_length=500)

    @model_validator(mode="after")
    def assets_are_unique(self) -> Self:
        seen: set[tuple[str, str, str]] = set()
        for asset in self.assets:
            if asset.key() in seen:
                raise ValueError(
                    f"asset listed twice: {asset.vendor} {asset.product} {asset.version or ''}"
                )
            seen.add(asset.key())
        return self


class InventoryFile(_Strict):
    """A whole inventory file: one or more `[[organisation]]` tables."""

    organisations: list[OrganisationIn] = Field(alias="organisation", min_length=1, max_length=1000)

    @model_validator(mode="after")
    def names_are_unique(self) -> Self:
        names = [o.name.casefold() for o in self.organisations]
        duplicates = sorted({n for n in names if names.count(n) > 1})
        if duplicates:
            raise ValueError(f"organisation listed twice: {', '.join(duplicates)}")
        return self


# ---------------------------------------------------------------- alias files


class VendorAliasGroup(_Strict):
    """`[[vendor]]`: several spellings of one vendor."""

    canonical: Name
    aliases: list[Name] = Field(min_length=1)


class ProductAliasGroup(_Strict):
    """`[[product]]`: several spellings of one product.

    `vendor` limits the aliases to that (canonical) vendor; leave it out to apply them
    to any vendor, in which case `canonical_vendor` says whose product it is.
    """

    vendor: Name | None = None
    aliases: list[Name] = Field(min_length=1)
    canonical: Name
    canonical_vendor: Name | None = None

    @model_validator(mode="after")
    def vendor_is_known(self) -> Self:
        if self.vendor is None and self.canonical_vendor is None:
            raise ValueError("an any-vendor alias needs canonical_vendor")
        return self

    def target(self) -> tuple[str, str]:
        """The normalised (vendor, product) these aliases resolve to."""
        vendor = self.canonical_vendor or self.vendor
        assert vendor is not None  # guaranteed by vendor_is_known  # noqa: S101  # nosec B101
        return normalise(vendor), normalise(self.canonical)


class AliasFile(_Strict):
    """The whole alias file. Checks the aliases make sense together."""

    vendors: list[VendorAliasGroup] = Field(default_factory=list, alias="vendor")
    products: list[ProductAliasGroup] = Field(default_factory=list, alias="product")

    @model_validator(mode="after")
    def aliases_are_consistent(self) -> Self:
        self.to_table()  # raises ValueError on any conflict
        return self

    def to_table(self) -> AliasTable:
        """Build the normalised lookup tables, raising ValueError on conflicts."""
        vendors: dict[str, str] = {}
        canonical_vendors = {normalise(g.canonical) for g in self.vendors}
        for group in self.vendors:
            target = normalise(group.canonical)
            for alias in map(normalise, group.aliases):
                if alias == target:
                    continue  # a name is trivially an alias of itself
                if alias in canonical_vendors:
                    raise ValueError(f"vendor alias {alias!r} is itself a canonical vendor")
                if vendors.get(alias, target) != target:
                    raise ValueError(f"vendor alias {alias!r} points to two vendors")
                vendors[alias] = target

        products: dict[tuple[str | None, str], tuple[str, str]] = {}
        for group in self.products:
            scope = normalise(group.vendor) if group.vendor else None
            if scope in vendors:
                raise ValueError(
                    f"product aliases are scoped to {scope!r}, which is an alias of "
                    f"{vendors[scope]!r}; use the canonical vendor name"
                )
            for alias in map(normalise, group.aliases):
                key = (scope, alias)
                if key in products and products[key] != group.target():
                    where = scope or "any vendor"
                    raise ValueError(f"product alias {alias!r} ({where}) is ambiguous")
                products[key] = group.target()
        return AliasTable(vendors=vendors, products=products)

    def rows(self) -> tuple[list[dict[str, str]], list[dict[str, str | None]]]:
        """Database rows for vendor_aliases and product_aliases."""
        table = self.to_table()
        vendor_rows = [{"alias": a, "vendor": v} for a, v in sorted(table.vendors.items())]
        product_rows = [
            {"vendor": scope, "alias": alias, "canonical_vendor": cv, "canonical_product": cp}
            for (scope, alias), (cv, cp) in sorted(
                table.products.items(), key=lambda item: (item[0][0] or "", item[0][1])
            )
        ]
        return vendor_rows, product_rows


# ---------------------------------------------------------------- reading files


def format_errors(exc: ValidationError) -> list[str]:
    """Turn pydantic's errors into short "where: what" lines."""
    lines = []
    for error in exc.errors(include_url=False, include_input=False):
        where = ""
        for part in error["loc"]:
            where += f"[{part}]" if isinstance(part, int) else f".{part}"
        message = error["msg"].removeprefix("Value error, ")
        lines.append(f"{where.lstrip('.') or 'file'}: {message}")
    return lines


def read_toml[M: BaseModel](path: Path | str, model: type[M]) -> M:
    """Read and validate a TOML file, raising InventoryFileError with every problem."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise InventoryFileError(path, [f"file is larger than {MAX_FILE_BYTES} bytes"])
        data: dict[str, Any] = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InventoryFileError(path, [f"cannot read file ({exc.strerror})"]) from exc
    except UnicodeDecodeError as exc:
        raise InventoryFileError(path, ["file is not UTF-8 text"]) from exc
    except tomllib.TOMLDecodeError as exc:
        raise InventoryFileError(path, [f"not valid TOML: {exc}"]) from exc
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise InventoryFileError(path, format_errors(exc)) from exc
