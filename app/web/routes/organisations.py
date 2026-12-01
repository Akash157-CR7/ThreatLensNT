"""Organisations and their assets: list, add, edit (admins), with inline asset editing.

Form input is validated with the same pydantic models as TOML imports
(app/inventory/schemas.py), so the web and the command line accept exactly the same
data. After any asset change the business is re-matched straight away.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Form, Request, status
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError
from sqlalchemy import func, select

from app.inventory.schemas import AssetIn, OrganisationIn, format_errors
from app.matching.store import match_all
from app.models import Asset, AssetCategory, Organisation
from app.security_log import security_event
from app.web import dashboard
from app.web.deps import Admin, AdminChecked, AppSettings, Db, Factory, User
from app.web.templating import render

router = APIRouter(prefix="/organisations")

Field = Annotated[str, Form(max_length=2000)]


def blank_to_none(value: str) -> str | None:
    return value.strip() or None


def is_htmx(request: Request) -> bool:
    return request.headers.get("HX-Request") == "true"


def not_found(request: Request) -> Response:
    return render(request, "error.html", {"message": "No such organisation."}, status_code=404)


def name_taken(db: Db, name: str, except_id: int | None = None) -> bool:
    """Names are unique ignoring case (the TOML import matches them that way)."""
    query = select(Organisation.id).where(func.lower(Organisation.name) == name.lower())
    if except_id is not None:
        query = query.where(Organisation.id != except_id)
    return db.scalar(query) is not None


# ------------------------------------------------------------------ organisations


@router.get("")
def list_organisations(request: Request, db: Db, _user: User) -> Response:
    return render(request, "organisations/list.html",
                  {"businesses": dashboard.business_health(db)})  # fmt: skip


def org_form(
    request: Request, org: Organisation | None, values: dict[str, Any], errors: list[str],
    status_code: int = 200,
) -> Response:  # fmt: skip
    return render(request, "organisations/form.html",
                  {"org": org, "values": values, "errors": errors}, status_code)  # fmt: skip


@router.get("/new")
def new_organisation(request: Request, _admin: Admin) -> Response:
    return org_form(request, None, {}, [])


def _validate_org(db: Db, values: dict[str, str], except_id: int | None) -> list[str]:
    try:
        OrganisationIn.model_validate(values)
    except ValidationError as exc:
        return format_errors(exc)
    if name_taken(db, values["name"].strip(), except_id):
        return ["name: another organisation already has this name"]
    return []


@router.post("")
def create_organisation(
    request: Request, db: Db, admin: AdminChecked,
    name: Field = "", sector: Field = "", town: Field = "", contact_email: Field = "",
) -> Response:  # fmt: skip
    values = {"name": name, "sector": sector, "town": town, "contact_email": contact_email}
    if errors := _validate_org(db, values, None):
        return org_form(request, None, values, errors, status.HTTP_400_BAD_REQUEST)
    valid = OrganisationIn.model_validate(values)
    org = Organisation(name=valid.name, sector=valid.sector, town=valid.town,
                       contact_email=str(valid.contact_email))  # fmt: skip
    db.add(org)
    db.commit()
    security_event("organisation_created", organisation=org.id, by=admin.user.email)
    return RedirectResponse(f"/organisations/{org.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/{org_id}")
def show_organisation(request: Request, db: Db, _user: User, org_id: int) -> Response:
    org = db.get(Organisation, org_id)
    if org is None:
        return not_found(request)
    return render(request, "organisations/detail.html", assets_context(db, org))


@router.get("/{org_id}/edit")
def edit_organisation(request: Request, db: Db, _admin: Admin, org_id: int) -> Response:
    org = db.get(Organisation, org_id)
    if org is None:
        return not_found(request)
    values = {"name": org.name, "sector": org.sector, "town": org.town,
              "contact_email": org.contact_email}  # fmt: skip
    return org_form(request, org, values, [])


@router.post("/{org_id}")
def update_organisation(
    request: Request, db: Db, admin: AdminChecked, org_id: int,
    name: Field = "", sector: Field = "", town: Field = "", contact_email: Field = "",
) -> Response:  # fmt: skip
    org = db.get(Organisation, org_id)
    if org is None:
        return not_found(request)
    values = {"name": name, "sector": sector, "town": town, "contact_email": contact_email}
    if errors := _validate_org(db, values, org_id):
        return org_form(request, org, values, errors, status.HTTP_400_BAD_REQUEST)
    valid = OrganisationIn.model_validate(values)
    org.name, org.sector, org.town = valid.name, valid.sector, valid.town
    org.contact_email = str(valid.contact_email)
    db.commit()
    security_event("organisation_updated", organisation=org.id, by=admin.user.email)
    return RedirectResponse(f"/organisations/{org.id}", status_code=status.HTTP_303_SEE_OTHER)


# ------------------------------------------------------------------ assets


def assets_context(
    db: Db, org: Organisation, *, errors: list[str] | None = None,
    values: dict[str, str] | None = None, editing: int | None = None, notice: str = "",
) -> dict[str, Any]:  # fmt: skip
    health = next((h for h in dashboard.business_health(db) if h.organisation.id == org.id), None)
    return {
        "org": org,
        "assets": org.assets,
        "scores": dashboard.asset_scores(db, org.id),
        "health": health,
        "to_fix": dashboard.products_to_fix(db, org.id),
        "categories": [c.value for c in AssetCategory],
        "errors": errors or [],
        "values": values or {},
        "editing": editing,
        "notice": notice,
    }


def assets_response(request: Request, context: dict[str, Any], status_code: int = 200) -> Response:
    """The assets section alone for HTMX, or the whole page otherwise."""
    template = "organisations/_assets.html" if is_htmx(request) else "organisations/detail.html"
    return render(request, template, context, status_code)


def _asset_values(vendor: str, product: str, version: str, category: str, notes: str) -> dict:
    return {"vendor": vendor, "product": product, "version": blank_to_none(version),
            "category": blank_to_none(category), "notes": blank_to_none(notes)}  # fmt: skip


def _validate_asset(org: Organisation, values: dict, except_id: int | None) -> list[str]:
    try:
        key = AssetIn.model_validate(values).key()
    except ValidationError as exc:
        return format_errors(exc)
    for other in org.assets:
        other_key = (other.vendor.casefold(), other.product.casefold(),
                     (other.version or "").casefold())  # fmt: skip
        if other.id != except_id and other_key == key:
            return ["this asset is already listed"]
    return []


def rematch(factory: Factory, settings: AppSettings, org_id: int) -> str:
    """Re-match one business after its assets changed; a short note for the page."""
    [summary] = match_all(factory, settings, [org_id])
    return f"Matching updated: {summary.total} matches ({summary.needs_review} need review)."


@router.post("/{org_id}/assets")
def add_asset(
    request: Request, db: Db, factory: Factory, settings: AppSettings, admin: AdminChecked,
    org_id: int,
    vendor: Field = "", product: Field = "", version: Field = "", category: Field = "",
    notes: Field = "",
) -> Response:  # fmt: skip
    org = db.get(Organisation, org_id)
    if org is None:
        return not_found(request)
    values = _asset_values(vendor, product, version, category, notes)
    if errors := _validate_asset(org, values, None):
        return assets_response(request, assets_context(db, org, errors=errors, values=values), 400)
    valid = AssetIn.model_validate(values)
    org.assets.append(Asset(**valid.model_dump(mode="json")))
    db.commit()
    security_event("asset_added", organisation=org_id, by=admin.user.email)
    notice = rematch(factory, settings, org_id)
    db.refresh(org)
    return assets_response(request, assets_context(db, org, notice=notice))


@router.get("/{org_id}/assets/{asset_id}/edit")
def edit_asset(request: Request, db: Db, _admin: Admin, org_id: int, asset_id: int) -> Response:
    org = db.get(Organisation, org_id)
    if org is None:
        return not_found(request)
    return assets_response(request, assets_context(db, org, editing=asset_id))


@router.post("/{org_id}/assets/{asset_id}")
def update_asset(
    request: Request, db: Db, factory: Factory, settings: AppSettings, admin: AdminChecked,
    org_id: int,
    asset_id: int, vendor: Field = "", product: Field = "", version: Field = "",
    category: Field = "", notes: Field = "",
) -> Response:  # fmt: skip
    org = db.get(Organisation, org_id)
    asset = db.get(Asset, asset_id)
    if org is None or asset is None or asset.organisation_id != org_id:
        return not_found(request)
    values = _asset_values(vendor, product, version, category, notes)
    if errors := _validate_asset(org, values, asset_id):
        context = assets_context(db, org, errors=errors, values=values, editing=asset_id)
        return assets_response(request, context, 400)
    for key, value in AssetIn.model_validate(values).model_dump(mode="json").items():
        setattr(asset, key, value)
    db.commit()
    security_event("asset_updated", organisation=org_id, asset=asset_id, by=admin.user.email)
    notice = rematch(factory, settings, org_id)
    db.refresh(org)
    return assets_response(request, assets_context(db, org, notice=notice))


@router.post("/{org_id}/assets/{asset_id}/delete")
def delete_asset(
    request: Request, db: Db, factory: Factory, settings: AppSettings, admin: AdminChecked,
    org_id: int,
    asset_id: int,
) -> Response:  # fmt: skip
    org = db.get(Organisation, org_id)
    asset = db.get(Asset, asset_id)
    if org is None or asset is None or asset.organisation_id != org_id:
        return not_found(request)
    org.assets.remove(asset)  # its matches and alert items go too (ON DELETE CASCADE)
    db.commit()
    security_event("asset_removed", organisation=org_id, asset=asset_id, by=admin.user.email)
    notice = rematch(factory, settings, org_id)
    db.refresh(org)
    return assets_response(request, assets_context(db, org, notice=notice))
