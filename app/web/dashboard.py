"""What the redesigned dashboard shows: plain-English views built on the database.

Pages call these functions; templates only lay the results out. The wording reuses the
email alerts' phrases (app/alerting/plain.py), so the dashboard and the emails describe a
threat the same way.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.alerting.content import AffectedAsset, AlertCandidate, AlertThreat, Entry, threat_entry
from app.alerting.plain import DEADLINE_DAYS, deadline_text, flaw_meaning, product_label
from app.clock import LOCAL_TZ, local_today
from app.inventory.normalise import normalise
from app.inventory.store import load_alias_table
from app.matching.score import Band, band
from app.models import (
    Alert,
    AlertStatus,
    Asset,
    FeedRun,
    FeedSource,
    Match,
    MatchStatus,
    Organisation,
    RunStatus,
    Threat,
)
from app.web.queries import score_range

PAGE_SIZE = 50
ALERTABLE = (MatchStatus.MATCHED.value, MatchStatus.CONFIRMED.value)

# ------------------------------------------------------------------ friendly labels

FEED_NAMES = {
    FeedSource.CISA_KEV: "CISA Known Exploited Vulnerabilities",
    FeedSource.ASD_ACSC: "ASD's ACSC alerts and advisories",
    FeedSource.THREATFOX: "abuse.ch ThreatFox",
    FeedSource.MITRE_ATTACK: "MITRE ATT&CK",
}
STATUS_LABELS = {
    "matched": "Matched", "needs_review": "Needs review", "confirmed": "Confirmed",
    "dismissed": "Dismissed", "sent": "Sent", "failed": "Failed", "pending": "Waiting",
    "success": "Up to date", "partial": "Partly updated", "skipped": "Off", "running": "Running",
}  # fmt: skip
METHOD_LABELS = {
    "exact": "Same product",
    "component": "Named in a combined product name",
    "description": "Named in the threat's description",
    "fuzzy": "Similar product name",
    "text": "Mentioned in an ASD alert",
}
KIND_LABELS = {"first": "First summary", "immediate": "Urgent alert", "digest": "Weekly digest"}
# How often each feed should succeed; twice this without a success counts as stale.
EXPECTED_HOURS = {FeedSource.CISA_KEV: 6, FeedSource.ASD_ACSC: 2, FeedSource.THREATFOX: 6,
                  FeedSource.MITRE_ATTACK: 24 * 8}  # fmt: skip


def relative_time(value: datetime | None, now: datetime | None = None) -> str:
    """ "just now", "5 minutes ago", "3 hours ago", "yesterday", "4 days ago", or a date."""
    if value is None:
        return "never"
    now = now or datetime.now(UTC)
    seconds = (now - value).total_seconds()
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        minutes = int(seconds // 60)
        return f"{minutes} minute{'s' * (minutes != 1)} ago"
    if seconds < 86400:
        hours = int(seconds // 3600)
        return f"{hours} hour{'s' * (hours != 1)} ago"
    days = (now.astimezone(LOCAL_TZ).date() - value.astimezone(LOCAL_TZ).date()).days
    if days <= 1:
        return "yesterday"
    if days < 7:
        return f"{days} days ago"
    return f"{value.astimezone(LOCAL_TZ):%-d %b %Y}"


def threat_headline(threat: Threat) -> str:
    """What the threat is about, as a name: "Microsoft Windows", "several Apple products"."""
    if threat.source == FeedSource.CISA_KEV and threat.vendor and threat.product:
        if normalise(threat.product) == "multiple products":
            return f"several {threat.vendor} products"
        return product_label(threat.vendor, threat.product)
    return threat.title


def threat_summary(threat: Threat) -> str:
    """One plain sentence: what the flaw lets attackers do, or the ASD warning's gist."""
    if threat.source == FeedSource.CISA_KEV:
        return f"The flaw {flaw_meaning(threat.title)}."
    text = threat.description.strip()
    return text if len(text) <= 160 else text[:157].rsplit(" ", 1)[0] + "…"


# ------------------------------------------------------------------ attention list


@dataclass(frozen=True)
class Attention:
    """One card on the home page: something that needs a person."""

    tone: str  # danger, warning, success or info (picks colour and icon)
    icon: str
    title: str
    detail: str
    link: str | None = None
    action: str | None = None


def _plural(count: int, word: str, plural: str | None = None) -> str:
    """ "1 business", "3 businesses"."""
    return f"{count} {word if count == 1 else (plural or word + 's')}"


def attention_items(db: Session, now: datetime | None = None) -> list[Attention]:
    """The few things worth doing now, most urgent first."""
    now = now or datetime.now(UTC)
    items: list[Attention] = []
    if not db.scalar(select(func.count()).select_from(Organisation)):
        detail = ("Tell ThreatLens NT what software a business runs, and it starts watching "
                  "for threats to it.")  # fmt: skip
        return [Attention("info", "building-2", "Add your first business", detail,
                          "/organisations/new", "Add a business")]  # fmt: skip

    for level, floor in ((Band.CRITICAL, 80), (Band.HIGH, 60)):
        rows = db.execute(
            select(Match.threat_id, Match.organisation_id, Match.score)
            .where(Match.status.in_(ALERTABLE), Match.score >= floor)
            .order_by(Match.score.desc(), Match.id)
        ).all()
        if not rows:
            continue
        threats, orgs = {r[0] for r in rows}, {r[1] for r in rows}
        top_threat = db.get(Threat, rows[0][0])
        top_org = db.get(Organisation, rows[0][1])
        start = (f" Start with {threat_headline(top_threat)} at {top_org.name.rstrip('.')}."
                 if top_threat and top_org else "")  # fmt: skip
        tone = "danger" if level is Band.CRITICAL else "warning"
        items.append(Attention(
            tone, "flame",
            f"{_plural(len(threats), f'{level} threat')} across "
            f"{_plural(len(orgs), 'business', 'businesses')}",
            f"Fix within {DEADLINE_DAYS[level]} days.{start}",
            f"/threats?tab={level}", "View",
        ))  # fmt: skip
        break

    review = db.execute(
        select(Asset, Threat).join(Match, Match.asset_id == Asset.id)
        .join(Threat, Match.threat_id == Threat.id)
        .where(Match.status == MatchStatus.NEEDS_REVIEW).order_by(Match.score.desc())
    ).all()  # fmt: skip
    if review:
        asset, threat = review[0]
        items.append(Attention(
            "warning", "circle-help",
            f"{_plural(len(review), 'possible match')} need{'s' * (len(review) == 1)} a decision",
            f"Is “{asset.product}” the same product as “{threat.product}”?",
            "/review", "Review",
        ))  # fmt: skip

    failed = db.scalar(select(func.count()).select_from(Alert).where(
        Alert.status == AlertStatus.FAILED)) or 0  # fmt: skip
    if failed:
        items.append(Attention("danger", "mail", f"{_plural(failed, 'email')} couldn't be sent",
                               "They'll be retried automatically. Check the mail settings if "
                               "this keeps happening.", "/alerts", "See emails"))  # fmt: skip

    feeds = feed_health(db, now)
    broken = [f for f in feeds if f.state == "bad"]
    if broken:
        names = ", ".join(f.name for f in broken)
        items.append(Attention("danger", "rss", f"Not updating: {names}",
                               "Threat data may be out of date until this is fixed.",
                               "/feeds", "See data sources"))  # fmt: skip
    elif any(f.latest is None for f in feeds if f.source == FeedSource.CISA_KEV):
        items.append(Attention("info", "clock", "No threat data yet",
                               "The worker fetches it within a minute of starting. To fetch it "
                               "now, run make collect.", "/feeds", "See data sources"))  # fmt: skip
    else:
        off = [f for f in feeds if f.state == "off"]
        detail = (f"{off[0].name} is off: add a free key to see malware activity."
                  if off else "Every source updated on schedule.")  # fmt: skip
        items.append(Attention("success", "circle-check", "Threat data is up to date", detail))
    return items


# ------------------------------------------------------------------ data sources


@dataclass(frozen=True)
class FeedHealth:
    source: str
    name: str
    state: str  # ok, warn, bad or off
    latest: FeedRun | None
    last_success_at: datetime | None
    note: str


def feed_health(db: Session, now: datetime | None = None) -> list[FeedHealth]:
    """Each source with a traffic-light state and a plain note."""
    now = now or datetime.now(UTC)
    result = []
    for source in FEED_NAMES:  # most important first: KEV, ASD, ThreatFox, ATT&CK
        latest = db.scalar(select(FeedRun).where(FeedRun.source == source)
                           .order_by(FeedRun.started_at.desc()))  # fmt: skip
        last_ok = db.scalar(select(func.max(FeedRun.finished_at)).where(
            FeedRun.source == source,
            FeedRun.status.in_([RunStatus.SUCCESS, RunStatus.PARTIAL])))  # fmt: skip
        stale_after = timedelta(hours=2 * EXPECTED_HOURS[source])
        if latest is None:
            state, note = "warn", "Hasn't run yet."
        elif latest.status == RunStatus.SKIPPED:
            state, note = "off", latest.error or "Turned off."
        elif latest.status == RunStatus.FAILED:
            state, note = "bad", latest.error or "The last update failed."
        elif last_ok is None or now - last_ok > stale_after:
            state, note = "bad", f"No successful update since {relative_time(last_ok, now)}."
        elif latest.status == RunStatus.PARTIAL:
            state, note = "warn", f"{latest.items_invalid} records were skipped as invalid."
        else:
            state, note = "ok", f"Updated {relative_time(last_ok, now)}."
        result.append(FeedHealth(source.value, FEED_NAMES[source], state, latest, last_ok, note))
    return result


# ------------------------------------------------------------------ businesses


@dataclass
class BusinessHealth:
    organisation: Organisation
    asset_count: int
    counts: dict[Band, int] = field(default_factory=dict)
    review: int = 0
    top_product: str | None = None
    top_score: int = 0
    last_alert_at: datetime | None = None

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    @property
    def worst(self) -> Band | None:
        return band(self.top_score) if self.top_product else None

    def bar(self) -> list[tuple[str, float, float]]:
        """(band, x, width) segments of a 100-wide risk bar, most severe first."""
        segments, x = [], 0.0
        for level in (Band.CRITICAL, Band.HIGH, Band.MEDIUM, Band.LOW):
            if self.total and self.counts.get(level):
                width = max(1.5, 100 * self.counts[level] / self.total)  # keep 1 visible
                segments.append((level.value, x, width))
                x += width
        scale = 100 / x if x > 100 else 1  # the minimum widths can push past 100
        return [(b, sx * scale, w * scale) for b, sx, w in segments]


def business_health(db: Session) -> list[BusinessHealth]:
    """Every business with its match counts by risk band and its most urgent product."""
    health = {
        org.id: BusinessHealth(org, count)
        for org, count in db.execute(
            select(Organisation, func.count(Asset.id))
            .outerjoin(Asset, Asset.organisation_id == Organisation.id)
            .group_by(Organisation.id).order_by(Organisation.name)
        )
    }  # fmt: skip
    for org_id, score, status in db.execute(select(Match.organisation_id, Match.score,
                                                   Match.status)):  # fmt: skip
        if status in ALERTABLE:
            level = band(score)
            health[org_id].counts[level] = health[org_id].counts.get(level, 0) + 1
        elif status == MatchStatus.NEEDS_REVIEW:
            health[org_id].review += 1
    tops = db.execute(
        select(Match.organisation_id, Asset.vendor, Asset.product, func.max(Match.score))
        .join(Asset, Match.asset_id == Asset.id).where(Match.status.in_(ALERTABLE))
        .group_by(Match.organisation_id, Asset.id)
        .order_by(Match.organisation_id, func.max(Match.score).desc(), Asset.id)
    )  # fmt: skip
    for org_id, vendor, product, score in tops:
        if health[org_id].top_product is None:
            health[org_id].top_product, health[org_id].top_score = (
                product_label(vendor, product),
                score,
            )
    for org_id, sent in db.execute(select(Alert.organisation_id, func.max(Alert.sent_at))
                                   .group_by(Alert.organisation_id)):  # fmt: skip
        if org_id in health:
            health[org_id].last_alert_at = sent
    return list(health.values())


def products_to_fix(db: Session, organisation_id: int, limit: int = 3) -> list[dict]:
    """One business's products, most urgent first, with counts (the email's grouping)."""
    rows = db.execute(
        select(Asset, func.max(Match.score), func.count(Match.id))
        .join(Match, Match.asset_id == Asset.id)
        .where(Match.organisation_id == organisation_id, Match.status.in_(ALERTABLE))
        .group_by(Asset.id).order_by(func.max(Match.score).desc(), Asset.id).limit(limit)
    )  # fmt: skip
    today = local_today()
    return [
        {"asset": asset, "score": score, "band": band(score), "count": count,
         "deadline": deadline_text(band(score), today)}
        for asset, score, count in rows
    ]  # fmt: skip


def asset_scores(db: Session, organisation_id: int) -> dict[int, tuple[int, int]]:
    """asset id -> (highest score, number of matches), counting alertable matches only."""
    rows = db.execute(
        select(Match.asset_id, func.max(Match.score), func.count(Match.id))
        .where(Match.organisation_id == organisation_id, Match.status.in_(ALERTABLE))
        .group_by(Match.asset_id)
    )  # fmt: skip
    return {asset_id: (score, count) for asset_id, score, count in rows}


# ------------------------------------------------------------------ threats (grouped)


class Tab(StrEnum):
    ALL = "all"
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    DISMISSED = "dismissed"


@dataclass(frozen=True)
class ThreatRow:
    threat: Threat
    score: int
    headline: str
    summary: str
    businesses: list[tuple[int, str]]

    @property
    def band(self) -> Band:
        return band(self.score)


def _threat_query(tab: Tab, organisation_id: int | None, search: str) -> Select:
    statuses = [MatchStatus.DISMISSED.value] if tab is Tab.DISMISSED else list(ALERTABLE)
    best = func.max(Match.score)
    query = (
        select(Threat, best.label("best"))
        .join(Match, Match.threat_id == Threat.id)
        .where(Match.status.in_(statuses))
        .group_by(Threat.id)
    )
    if organisation_id is not None:
        query = query.where(Match.organisation_id == organisation_id)
    if search:
        query = query.where(
            Threat.title.icontains(search, autoescape=True)
            | Threat.external_id.icontains(search, autoescape=True)
            | Threat.vendor.icontains(search, autoescape=True)
            | Threat.product.icontains(search, autoescape=True)
        )
    if tab in (Tab.CRITICAL, Tab.HIGH, Tab.MEDIUM, Tab.LOW):
        low, high = score_range(Band(tab.value))
        query = query.having(best.between(low, high))
    return query


def threat_rows(
    db: Session, tab: Tab = Tab.ALL, organisation_id: int | None = None, search: str = "",
    page: int = 1,
) -> tuple[list[ThreatRow], int]:  # fmt: skip
    """One row per threat (not per business), highest risk first, and the total."""
    query = _threat_query(tab, organisation_id, search.strip()[:100])
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.execute(
        query.order_by(func.max(Match.score).desc(), Threat.published_at.desc(), Threat.id)
        .limit(PAGE_SIZE).offset((max(page, 1) - 1) * PAGE_SIZE)
    ).all()  # fmt: skip
    statuses = [MatchStatus.DISMISSED.value] if tab is Tab.DISMISSED else list(ALERTABLE)
    who: dict[int, list[tuple[int, str]]] = defaultdict(list)
    for threat_id, org_id, name in db.execute(
        select(Match.threat_id, Organisation.id, Organisation.name)
        .join(Organisation, Match.organisation_id == Organisation.id)
        .where(Match.threat_id.in_([t.id for t, _ in rows]), Match.status.in_(statuses))
        .distinct()
        .order_by(Organisation.name)
    ):  # fmt: skip
        who[threat_id].append((org_id, name))
    return [ThreatRow(t, s, threat_headline(t), threat_summary(t), who[t.id])
            for t, s in rows], total  # fmt: skip


@dataclass(frozen=True)
class ThreatDetail:
    entry: Entry  # the email's four answers for this threat
    matches: list[tuple[Match, Organisation, Asset]]


def threat_detail(db: Session, threat_id: int, today: date | None = None) -> ThreatDetail | None:
    """Everything about one threat: the plain-English answers and every business it hits."""
    threat = db.get(Threat, threat_id)
    if threat is None:
        return None
    rows = db.execute(
        select(Match, Organisation, Asset)
        .join(Organisation, Match.organisation_id == Organisation.id)
        .join(Asset, Match.asset_id == Asset.id)
        .where(Match.threat_id == threat_id).order_by(Organisation.name, Asset.product)
    ).all()  # fmt: skip
    if not rows:
        return None
    table = load_alias_table(db)
    alert_threat = AlertThreat(
        threat.id, threat.source, threat.external_id, threat.title, threat.description,
        threat.vendor, threat.product, threat.required_action, (threat.raw or {}).get("notes"),
        threat.reference_url, threat.ransomware_flag, threat.published_at,
    )  # fmt: skip
    candidates = [
        AlertCandidate(AffectedAsset(a.id, a.vendor, a.product, a.version, a.category,
                                     table.resolve(a.vendor, a.product).vendor),
                       alert_threat, m.score)
        for m, _o, a in rows
    ]  # fmt: skip
    entry = threat_entry(candidates, today or local_today())
    return ThreatDetail(entry, [(m, o, a) for m, o, a in rows])


# ------------------------------------------------------------------ review queue


@dataclass(frozen=True)
class ReviewItem:
    match: Match
    organisation: Organisation
    asset: Asset
    threat: Threat

    @property
    def similarity(self) -> int:
        return round(self.match.confidence * 100)


def review_items(db: Session) -> list[ReviewItem]:
    rows = db.execute(
        select(Match, Organisation, Asset, Threat)
        .join(Organisation, Match.organisation_id == Organisation.id)
        .join(Asset, Match.asset_id == Asset.id)
        .join(Threat, Match.threat_id == Threat.id)
        .where(Match.status == MatchStatus.NEEDS_REVIEW)
        .order_by(Match.score.desc(), Match.id)
    )
    return [ReviewItem(*row) for row in rows]


def review_count(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(Match).where(
        Match.status == MatchStatus.NEEDS_REVIEW)) or 0  # fmt: skip


def organisation_names(db: Session) -> list[tuple[int, str]]:
    rows = db.execute(select(Organisation.id, Organisation.name).order_by(Organisation.name))
    return [(org_id, name) for org_id, name in rows]
