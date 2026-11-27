"""Feed collectors. Add a new source by subclassing Collector and registering it here."""

from app.collectors.asd_acsc import AsdAcscCollector
from app.collectors.base import Collector, RunSummary, run_collector
from app.collectors.cisa_kev import CisaKevCollector
from app.collectors.threatfox import ThreatFoxCollector

# Short names used by the CLI and the scheduler.
COLLECTORS: dict[str, type[Collector]] = {
    "kev": CisaKevCollector,
    "asd": AsdAcscCollector,
    "threatfox": ThreatFoxCollector,
}

__all__ = ["COLLECTORS", "Collector", "RunSummary", "run_collector"]
