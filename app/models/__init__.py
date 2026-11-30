"""ORM models. Import every model module here so Alembic can see all tables."""

from app.models.alert import Alert, AlertItem, AlertKind, AlertStatus
from app.models.alias import ProductAlias, VendorAlias
from app.models.asset import Asset, AssetCategory
from app.models.attack import AttackSoftware, AttackSoftwareTechnique
from app.models.base import Base
from app.models.feed_run import FeedRun, FeedSource, RunStatus
from app.models.ioc import Ioc
from app.models.match import HUMAN_STATUSES, Match, MatchMethod, MatchStatus
from app.models.organisation import Organisation
from app.models.threat import Threat
from app.models.user import LoginAttempt, Role, User, UserSession

__all__ = [
    "HUMAN_STATUSES",
    "Alert",
    "AlertItem",
    "AlertKind",
    "AlertStatus",
    "Asset",
    "AssetCategory",
    "AttackSoftware",
    "AttackSoftwareTechnique",
    "Base",
    "FeedRun",
    "FeedSource",
    "Ioc",
    "LoginAttempt",
    "Match",
    "MatchMethod",
    "MatchStatus",
    "Organisation",
    "ProductAlias",
    "Role",
    "RunStatus",
    "Threat",
    "User",
    "UserSession",
    "VendorAlias",
]
