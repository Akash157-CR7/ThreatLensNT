"""Dashboard pages: content, forms, inline asset editing, match review, permissions."""

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.alerting.mailer import MailError
from app.alerting.store import run_alerts
from app.attack.parse import parse_bundle
from app.attack.sync import store
from app.config import Settings
from app.matching.store import match_all
from app.models import Asset, Ioc, Match, Organisation, Threat, User
from tests.db.web import page_token
from tests.helpers import fixture_bytes

HTMX = {"HX-Request": "true"}
TOP_END, KATHERINE, RED_CENTRE = 1, 2, 3


@pytest.fixture
def matched(matching_db: sessionmaker[Session], settings: Settings) -> None:
    match_all(matching_db, settings)


def post(client: TestClient, path: str, data: dict[str, str] | None = None, *, htmx: bool = False):
    headers = HTMX if htmx else {}
    return client.post(path, data={"csrf_token": page_token(client), **(data or {})},
                       headers=headers)  # fmt: skip


# ------------------------------------------------------------------ overview and lists


@pytest.mark.usefixtures("matched")
def test_home_says_what_needs_attention(admin: TestClient) -> None:
    html = admin.get("/").text
    assert "What needs your attention" in html
    # Office (score 95, ransomware) hits all three demo businesses
    assert "1 critical threat across 3 businesses" in html
    assert "Start with Microsoft Office at" in html
    assert "1 possible match needs a decision" in html
    assert "No threat data yet" in html  # no feed runs in the test database
    assert 'href="/review"' in html and 'class="count"' in html  # sidebar badge


@pytest.mark.usefixtures("matched")
def test_home_business_cards_and_urgent_threats(admin: TestClient) -> None:
    html = admin.get("/").text
    assert html.count('class="card business"') == 3
    assert "Fix first: <strong>Microsoft 365</strong>" in html
    assert '<rect class="seg-critical"' in html  # the risk bar is SVG, not inline styles
    assert "Most urgent threats" in html and "Microsoft Office" in html


def test_home_with_no_businesses(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    with matching_db() as db:
        for org in db.scalars(select(Organisation)):
            db.delete(org)
        db.commit()
    assert "Add your first business" in admin.get("/").text


@pytest.mark.usefixtures("matched")
def test_organisation_list_and_detail(admin: TestClient) -> None:
    html = admin.get("/organisations").text
    assert "Top End Ledger Co." in html and "badge demo" in html
    detail = admin.get(f"/organisations/{TOP_END}").text
    assert "fictional demo business" in detail
    assert "Fix these first" in detail and "Microsoft 365" in detail
    assert "ConnectWise ScreenConnect" in detail and "Add a product" in detail
    assert "Synology Synology" not in detail  # the vendor isn't repeated


def test_unknown_organisation_is_404(admin: TestClient) -> None:
    assert admin.get("/organisations/999").status_code == 404
    assert admin.get("/organisations/999/edit").status_code == 404


# ------------------------------------------------------------------ organisation forms


def test_admin_adds_an_organisation(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    response = post(admin, "/organisations", {
        "name": "Palmerston Plumbing", "sector": "Trades", "town": "Palmerston",
        "contact_email": "office@palmerstonplumbing.example",
    })  # fmt: skip
    assert response.status_code == 303
    with matching_db() as db:
        org = db.scalar(select(Organisation).where(Organisation.name == "Palmerston Plumbing"))
    assert org is not None and response.headers["location"] == f"/organisations/{org.id}"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"contact_email": "not-an-email"}, "contact_email"),
        ({"name": ""}, "name"),
        ({"name": "top end ledger co."}, "another organisation already has this name"),
        ({"town": "Darwin\x1b[31m"}, "control"),
    ],
)
def test_bad_organisation_input_is_rejected(
    admin: TestClient, changes: dict[str, str], message: str
) -> None:
    form = {"name": "New Biz", "sector": "Retail", "town": "Darwin",
            "contact_email": "a@newbiz.example", **changes}  # fmt: skip
    response = post(admin, "/organisations", form)
    assert response.status_code == 400
    assert message in response.text


def test_admin_edits_an_organisation(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    assert "Edit Top End Ledger Co." in admin.get(f"/organisations/{TOP_END}/edit").text
    response = post(admin, f"/organisations/{TOP_END}", {
        "name": "Top End Ledger Co.", "sector": "Accounting", "town": "Darwin City",
        "contact_email": "it@topendledger.example",
    })  # fmt: skip
    assert response.status_code == 303
    with matching_db() as db:
        assert db.get(Organisation, TOP_END).town == "Darwin City"  # type: ignore[union-attr]
    bad = post(admin, f"/organisations/{TOP_END}", {"name": "", "sector": "x", "town": "y",
                                                    "contact_email": "it@x.example"})  # fmt: skip
    assert bad.status_code == 400


def test_hostile_text_is_escaped(admin: TestClient) -> None:
    hostile = {"name": '<script>alert("x")</script>', "sector": "<b>S</b>", "town": "Darwin",
               "contact_email": "x@evil.example"}  # fmt: skip
    post(admin, "/organisations", hostile)
    html = admin.get("/organisations").text
    assert "<script>alert" not in html
    assert "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;" in html


# ------------------------------------------------------------------ assets (HTMX)


def test_add_asset_rematches(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    response = post(admin, f"/organisations/{KATHERINE}/assets",
                    {"vendor": "Fortinet", "product": "FortiGate", "category": "firewall"},
                    htmx=True)  # fmt: skip
    assert response.status_code == 200
    assert 'id="assets"' in response.text and "<html" not in response.text  # just the section
    assert "Matching updated:" in response.text
    with matching_db() as db:
        fortios = db.scalars(select(Match).join(Asset, Match.asset_id == Asset.id)
                             .where(Asset.product == "FortiGate",
                                    Match.organisation_id == KATHERINE)).all()  # fmt: skip
    assert len(fortios) == 1


def test_add_asset_without_htmx_returns_the_page(admin: TestClient) -> None:
    response = post(admin, f"/organisations/{KATHERINE}/assets",
                    {"vendor": "Zoom", "product": "Workplace"})  # fmt: skip
    assert response.status_code == 200 and "<html" in response.text


@pytest.mark.parametrize(
    ("form", "message"),
    [
        ({"vendor": "", "product": "X"}, "vendor"),
        ({"vendor": "apple", "product": "IPAD"}, "already listed"),  # case doesn't matter
        ({"vendor": "Acme", "product": "Widget", "category": "spaceship"}, "category"),
    ],
)
def test_bad_asset_input(admin: TestClient, form: dict[str, str], message: str) -> None:
    response = post(admin, f"/organisations/{KATHERINE}/assets", form, htmx=True)
    assert response.status_code == 400
    assert message in response.text


def asset_id(factory: sessionmaker[Session], org_id: int, product: str) -> int:
    with factory() as db:
        found = db.scalar(select(Asset.id).where(Asset.organisation_id == org_id,
                                                 Asset.product == product))  # fmt: skip
    assert found is not None
    return found


@pytest.mark.usefixtures("matched")
def test_edit_asset_changes_its_matches(
    admin: TestClient, matching_db: sessionmaker[Session]
) -> None:
    fortigate = asset_id(matching_db, TOP_END, "FortiGate")
    editing = admin.get(f"/organisations/{TOP_END}/assets/{fortigate}/edit", headers=HTMX)
    assert 'class="editing"' in editing.text
    response = post(admin, f"/organisations/{TOP_END}/assets/{fortigate}",
                    {"vendor": "Fortinet", "product": "FortiWeb", "category": "firewall"},
                    htmx=True)  # fmt: skip
    assert response.status_code == 200 and "FortiWeb" in response.text
    with matching_db() as db:
        assert db.scalars(select(Match).where(Match.asset_id == fortigate)).all() == []


def test_edit_asset_validation(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    fortigate = asset_id(matching_db, TOP_END, "FortiGate")
    response = post(admin, f"/organisations/{TOP_END}/assets/{fortigate}",
                    {"vendor": "Fortinet", "product": ""}, htmx=True)  # fmt: skip
    assert response.status_code == 400 and 'class="editing"' in response.text


@pytest.mark.usefixtures("matched")
def test_delete_asset(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    fortigate = asset_id(matching_db, TOP_END, "FortiGate")
    response = post(admin, f"/organisations/{TOP_END}/assets/{fortigate}/delete", htmx=True)
    assert response.status_code == 200 and "<td>FortiGate</td>" not in response.text
    with matching_db() as db:
        assert db.get(Asset, fortigate) is None


def test_assets_of_another_business_are_off_limits(
    admin: TestClient, matching_db: sessionmaker[Session]
) -> None:
    fortigate = asset_id(matching_db, TOP_END, "FortiGate")
    assert post(admin, f"/organisations/{KATHERINE}/assets/{fortigate}/delete").status_code == 404
    response = post(admin, f"/organisations/{KATHERINE}/assets/{fortigate}",
                    {"vendor": "X", "product": "Y"})  # fmt: skip
    assert response.status_code == 404


# ------------------------------------------------------------------ viewers


@pytest.mark.parametrize("path", ["/organisations/new", "/organisations/1/edit"])
def test_viewer_cannot_open_edit_forms(viewer: TestClient, path: str) -> None:
    assert viewer.get(path).status_code == 403


@pytest.mark.usefixtures("matched")
def test_viewer_cannot_change_anything(viewer: TestClient) -> None:
    token = page_token(viewer, "/organisations/1")
    for path in ("/organisations", "/organisations/1/assets", "/matches/1/review"):
        assert viewer.post(path, data={"csrf_token": token}).status_code == 403
    html = viewer.get(f"/organisations/{TOP_END}").text
    assert "Add a product" not in html and 'aria-label="Remove' not in html
    review = viewer.get("/review").text
    assert "Same product: alert them" not in review and "An admin can decide" in review


# ------------------------------------------------------------------ matches


@pytest.mark.usefixtures("matched")
@pytest.mark.parametrize(
    ("query", "count"),
    [("", 2), ("?tab=critical", 1), ("?tab=medium", 1), ("?tab=high", 0), ("?org=1", 2),
     ("?org=2", 1), ("?q=forti", 1), ("?q=CVE-2026-0001", 1), ("?q=%25", 0),
     ("?tab=bogus", 2), ("?tab=dismissed", 0), ("?page=9", 2), ("?org=x", 2)],
)  # fmt: skip
def test_threat_tabs_filters_and_search(admin: TestClient, query: str, count: int) -> None:
    html = admin.get(f"/threats{query}").text
    assert f"{count} threat{'s' if count != 1 else ''}" in html


@pytest.mark.usefixtures("matched")
def test_one_row_per_threat_with_every_business(admin: TestClient) -> None:
    html = admin.get("/threats").text
    assert html.count('<details class="threat"') == 2  # Office and FortiOS
    office_row = html[html.index("Microsoft Office") :]
    for name in ("Katherine River Trails", "Red Centre Community Hub", "Top End Ledger Co."):
        assert name in office_row
    assert "The flaw" in html  # plain-English summary, not the raw title


@pytest.mark.usefixtures("matched")
def test_threat_detail_answers_the_four_questions(
    admin: TestClient, matching_db: sessionmaker[Session]
) -> None:
    with matching_db() as db:
        office = db.scalar(select(Threat.id).where(Threat.external_id == "CVE-2026-0001"))
    html = admin.get(f"/threats/{office}", headers=HTMX).text
    for heading in ("What is happening?", "What should be done?", "By when?"):
        assert heading in html
    assert "Within 2 days, by " in html  # sentence case, dates keep their capitals
    assert html.count('<tr id="match-') == 3
    assert admin.get("/threats/99999").status_code == 404


def test_old_matches_links_redirect(admin: TestClient) -> None:
    assert admin.get("/matches?status=needs_review").headers["location"] == "/review"
    assert admin.get("/matches?band=critical").headers["location"] == "/threats?tab=critical"
    assert admin.get("/matches?band=nope").headers["location"] == "/threats?tab=all"
    assert admin.get("/matches").headers["location"] == "/threats"


@pytest.mark.usefixtures("matched")
def test_review_page_decide_and_undo(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    with matching_db() as db:
        review = db.scalar(select(Match).where(Match.status == "needs_review"))
        admin_id = db.scalar(select(User.id))
    assert review is not None
    page = admin.get("/review").text
    assert "Worry-Free Business Security" in page and "89%" in page
    path = f"/matches/{review.id}/review"

    decided = post(admin, path, {"action": "confirm", "view": "review"}, htmx=True)
    assert decided.status_code == 200
    assert "It will be in the business&#39;s next email." in decided.text
    assert 'hx-swap-oob="beforeend:#toasts"' in decided.text  # the confirmation message
    with matching_db() as db:
        confirmed = db.get(Match, review.id)
        assert confirmed is not None and confirmed.status == "confirmed"
        assert confirmed.reviewed_by_id == admin_id and confirmed.reviewed_at is not None
        assert confirmed.reviewed_at <= datetime.now(UTC)

    undone = post(admin, path, {"action": "reset", "view": "review"}, htmx=True)
    assert "Same product: alert them" in undone.text  # the question is back
    assert "All caught up" not in admin.get("/review").text

    post(admin, path, {"action": "dismiss", "view": "review"}, htmx=True)
    assert "All caught up" in admin.get("/review").text


@pytest.mark.usefixtures("matched")
def test_review_from_a_threat_detail_row(
    admin: TestClient, matching_db: sessionmaker[Session]
) -> None:
    with matching_db() as db:
        match = db.scalar(select(Match).where(Match.status == "matched"))
    assert match is not None
    row = post(admin, f"/matches/{match.id}/review", {"action": "dismiss"}, htmx=True)
    assert row.text.lstrip().startswith("{") is False and "<tr id=" in row.text
    assert "Dismissed" in row.text and "Restore" in row.text
    assert post(admin, f"/matches/{match.id}/review", {"action": "reset"}).status_code == 303
    assert post(admin, f"/matches/{match.id}/review", {"action": "explode"}).status_code == 404
    assert post(admin, "/matches/99999/review", {"action": "confirm"}).status_code == 404


# ------------------------------------------------------------------ alerts


class Outbox:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    def __call__(self, _message: object) -> None:
        if self.fail:
            raise MailError("SMTP delivery failed (ConnectionRefusedError)")


@pytest.mark.usefixtures("matched")
def test_alert_history_and_detail(
    admin: TestClient, matching_db: sessionmaker[Session], settings: Settings
) -> None:
    assert "No emails yet" in admin.get("/alerts").text
    run_alerts(matching_db, settings, Outbox(), organisation_ids=[TOP_END])
    run_alerts(matching_db, settings, Outbox(fail=True), organisation_ids=[KATHERINE])
    html = admin.get("/alerts").text
    assert "Top End Ledger Co." in html and "sent" in html
    assert "failed" in html and "ConnectionRefusedError" in html
    assert '<span class="chip">Katherine River Trails</span>' not in admin.get("/alerts?org=1").text
    detail = admin.get("/alerts/1").text
    assert '<pre class="email">Hello Top End Ledger Co.,' in detail
    assert admin.get("/alerts/999").status_code == 404
    assert "First summary" in html  # friendly email kind, not "first"


# ------------------------------------------------------------------ feeds and ATT&CK


def test_feeds_page_explains_missing_threatfox_data(admin: TestClient) -> None:
    html = admin.get("/feeds").text
    assert "THREATFOX_AUTH_KEY" in html and "No malware data from the last 7 days" in html
    assert "The MITRE Corporation" in html


def test_malware_this_week_with_attack_techniques(
    admin: TestClient, matching_db: sessionmaker[Session]
) -> None:
    now = datetime.now(UTC)
    with matching_db() as db, db.begin():
        store(db, parse_bundle(fixture_bytes("mitre_attack/enterprise_sample.json")))
        for n, family in enumerate(["Cobalt Strike", "Cobalt Strike", "Beacon", "Unknown Thing"]):
            db.add(Ioc(
                source="threatfox", external_id=str(n), ioc=f"bad{n}.example", ioc_type="domain",
                threat_type="botnet_cc", malware_printable=family, confidence_level=90,
                first_seen_at=now, raw={}, content_hash="h",
            ))  # fmt: skip
    html = admin.get("/feeds").text
    assert "Cobalt Strike" in html and "2 new indicators" in html
    assert "S0154 Cobalt Strike" in html and "T1059.001" in html  # alias "Beacon" too
    assert "not in ATT&amp;CK" in html  # Unknown Thing
    assert "bad0.example" not in html  # indicator values are never shown
