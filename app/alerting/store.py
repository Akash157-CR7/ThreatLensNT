"""Decide what to email, save it in the outbox, send it, and retry failures.

The outbox pattern, per organisation:
1. Claim: in one transaction, render the email and save it as a `pending` alert with
   one alert_item per (asset, threat) it covers, then commit. UNIQUE (asset_id,
   threat_id) on alert_items means a pair can never be claimed twice.
2. Deliver: in a second transaction, send each pending or failed alert (under the
   attempt limit) and mark it `sent` or `failed`. A failed alert is retried on the
   next run with exactly the same stored email.
A duplicate is only possible if the process dies after the SMTP server accepted the
email but before step 2 commits. A lost alert is not possible.

Both steps hold the organisation's advisory lock (the same one matching uses), so
alerting never reads half-saved matches, and two workers never send the same alert.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.alerting.content import (
    AffectedAsset,
    AlertCandidate,
    AlertThreat,
    build_content,
)
from app.alerting.mailer import Mailer, MailError, build_message
from app.alerting.render import RenderedEmail, render
from app.clock import local_today
from app.config import Settings
from app.inventory.store import load_alias_table
from app.matching.store import lock_organisation
from app.models import (
    Alert,
    AlertItem,
    AlertKind,
    AlertStatus,
    Asset,
    Match,
    MatchStatus,
    Organisation,
    Threat,
)

ALERTABLE = (MatchStatus.MATCHED.value, MatchStatus.CONFIRMED.value)  # never needs_review
MAX_ERROR = 500  # alerts.last_error column size


@dataclass
class AlertRun:
    """What one run did for one organisation."""

    organisation_id: int
    created: AlertKind | None = None  # the kind of alert claimed this run, if any
    items: int = 0
    sent: int = 0
    failed: int = 0


def has_alerts(session: Session, organisation_id: int) -> bool:
    """Has this organisation ever been sent (or been due) an alert?"""
    query = select(Alert.id).where(Alert.organisation_id == organisation_id).limit(1)
    return session.scalar(query) is not None


def unalerted_candidates(session: Session, organisation_id: int) -> list[AlertCandidate]:
    """Alertable matches whose (asset, threat) pair no alert has covered yet."""
    table = load_alias_table(session)
    rows = session.execute(
        select(
            Match.score,
            Asset.id, Asset.vendor, Asset.product, Asset.version, Asset.category,
            Threat.id, Threat.source, Threat.external_id, Threat.title, Threat.description,
            Threat.vendor, Threat.product, Threat.required_action, Threat.raw["notes"].astext,
            Threat.reference_url, Threat.ransomware_flag, Threat.published_at,
        )
        .join(Asset, Match.asset_id == Asset.id)
        .join(Threat, Match.threat_id == Threat.id)
        .outerjoin(
            AlertItem,
            and_(AlertItem.asset_id == Match.asset_id, AlertItem.threat_id == Match.threat_id),
        )
        .where(
            Match.organisation_id == organisation_id,
            Match.status.in_(ALERTABLE),
            AlertItem.id.is_(None),
        )
        .order_by(Match.score.desc(), Match.id)
    )  # fmt: skip
    candidates = []
    for score, a_id, a_vendor, a_product, version, category, *threat in rows:
        canonical = table.resolve(a_vendor, a_product).vendor
        asset = AffectedAsset(a_id, a_vendor, a_product, version, category, canonical)
        candidates.append(AlertCandidate(asset, AlertThreat(*threat), score))
    return candidates


def choose(
    kind: AlertKind | None, first_time: bool, candidates: Sequence[AlertCandidate],
    settings: Settings,
) -> tuple[AlertKind, list[AlertCandidate]]:  # fmt: skip
    """Which kind of alert is due, and which candidates it covers.

    `kind=None` means "the normal run": a first summary if the organisation has never
    had an alert, otherwise an immediate alert for high scores only. The digest takes
    everything left.
    """
    if first_time:
        return AlertKind.FIRST, list(candidates)
    if kind is AlertKind.DIGEST:
        return AlertKind.DIGEST, list(candidates)
    urgent = [c for c in candidates if c.score >= settings.alert_immediate_min_score]
    return AlertKind.IMMEDIATE, urgent


def compose(
    session: Session, organisation: Organisation, kind: AlertKind,
    candidates: Sequence[AlertCandidate], today: date,
) -> RenderedEmail:  # fmt: skip
    """Render the email for these candidates."""
    asset_count = session.scalar(
        select(func.count()).select_from(Asset).where(Asset.organisation_id == organisation.id)
    )
    content = build_content(kind, organisation.name, candidates, today, asset_count or 0)
    return render(content)


def claim(
    session: Session,
    organisation_id: int,
    settings: Settings,
    kind: AlertKind | None = None,
    today: date | None = None,
) -> tuple[Alert | None, int]:
    """Step 1: save the due alert as pending, with its items. The caller commits.

    Returns the alert (None if nothing is due) and how many items it covers.
    """
    lock_organisation(session, organisation_id)
    organisation = session.get(Organisation, organisation_id)
    if organisation is None:
        return None, 0
    candidates = unalerted_candidates(session, organisation_id)
    chosen_kind, chosen = choose(kind, not has_alerts(session, organisation_id), candidates,
                                 settings)  # fmt: skip
    if not chosen:
        return None, 0
    email = compose(session, organisation, chosen_kind, chosen, today or local_today())
    alert = Alert(
        organisation_id=organisation_id, kind=chosen_kind.value, status=AlertStatus.PENDING.value,
        recipient=organisation.contact_email, subject=email.subject, body_text=email.text,
        body_html=email.html, attempts=0,
    )  # fmt: skip
    alert.items = [
        AlertItem(asset_id=c.asset.id, threat_id=c.threat.id, score=c.score) for c in chosen
    ]
    session.add(alert)
    session.flush()
    return alert, len(chosen)


def deliver(
    session: Session, organisation_id: int, settings: Settings, mailer: Mailer
) -> tuple[int, int]:
    """Step 2: send every pending or retryable alert. The caller commits.

    Returns (sent, failed).
    """
    lock_organisation(session, organisation_id)
    due = session.scalars(
        select(Alert)
        .where(
            Alert.organisation_id == organisation_id,
            Alert.status.in_([AlertStatus.PENDING.value, AlertStatus.FAILED.value]),
            Alert.attempts < settings.alert_max_attempts,
        )
        .order_by(Alert.id)
    ).all()
    sent = failed = 0
    for alert in due:
        alert.attempts += 1
        message = build_message(
            sender=settings.alert_from, recipient=alert.recipient, subject=alert.subject,
            text=alert.body_text, html=alert.body_html, alert_id=alert.id,
        )  # fmt: skip
        try:
            mailer(message)
        except MailError as exc:
            alert.status, alert.last_error = AlertStatus.FAILED.value, str(exc)[:MAX_ERROR]
            failed += 1
            continue
        alert.status, alert.sent_at, alert.last_error = AlertStatus.SENT.value, _now(), None
        sent += 1
    session.flush()
    return sent, failed


def _now() -> datetime:
    return datetime.now(UTC)


def run_alerts(
    session_factory: sessionmaker[Session],
    settings: Settings,
    mailer: Mailer,
    *,
    kind: AlertKind | None = None,
    organisation_ids: Sequence[int] | None = None,
    today: date | None = None,
) -> list[AlertRun]:
    """Claim and deliver for every (or the given) organisation.

    `kind=None` is the normal run (first summary or immediate); `AlertKind.DIGEST` is
    the weekly digest. Each organisation's two steps are separate transactions.
    """
    with session_factory() as session:
        ids = list(organisation_ids or session.scalars(
            select(Organisation.id).order_by(Organisation.id)
        ))  # fmt: skip
    runs = []
    for organisation_id in ids:
        run = AlertRun(organisation_id)
        with session_factory() as session, session.begin():
            alert, run.items = claim(session, organisation_id, settings, kind, today)
            run.created = AlertKind(alert.kind) if alert else None
        with session_factory() as session, session.begin():
            run.sent, run.failed = deliver(session, organisation_id, settings, mailer)
        runs.append(run)
    return runs


def preview(
    session: Session,
    organisation_id: int,
    settings: Settings,
    kind: AlertKind | None = None,
    today: date | None = None,
) -> tuple[AlertKind, RenderedEmail, int] | None:
    """What `claim` would create now, without saving anything. None if nothing is due.

    `kind=FIRST` previews the first summary even for an organisation that has had one.
    """
    organisation = session.get(Organisation, organisation_id)
    if organisation is None:
        return None
    candidates = unalerted_candidates(session, organisation_id)
    first_time = kind is AlertKind.FIRST or (
        kind is None and not has_alerts(session, organisation_id)
    )
    chosen_kind, chosen = choose(kind, first_time, candidates, settings)
    if not chosen:
        return None
    return chosen_kind, compose(session, organisation, chosen_kind, chosen,
                                today or local_today()), len(chosen)  # fmt: skip


def history(session: Session, organisation_id: int) -> list[tuple[Alert, int]]:
    """Every alert for an organisation, newest first, with how many items each covered."""
    rows = session.execute(
        select(Alert, func.count(AlertItem.id))
        .outerjoin(AlertItem, AlertItem.alert_id == Alert.id)
        .where(Alert.organisation_id == organisation_id)
        .group_by(Alert.id)
        .order_by(Alert.id.desc())
    )
    return [(alert, count) for alert, count in rows]
