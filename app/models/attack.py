"""attack_software and attack_software_techniques: MITRE ATT&CK context for malware.

Only what the dashboard needs is kept from the ~55 MB ATT&CK file: each malware/tool
entry, its aliases, and the techniques ATT&CK says it uses.
"""

from sqlalchemy import ForeignKey, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class AttackSoftware(Base):
    """An ATT&CK software entry, e.g. S0154 Cobalt Strike."""

    __tablename__ = "attack_software"

    id: Mapped[int] = mapped_column(primary_key=True)
    attack_id: Mapped[str] = mapped_column(String(16), unique=True)  # e.g. "S0154"
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(16))  # "malware" or "tool"
    aliases: Mapped[list[str]] = mapped_column(ARRAY(String(255)), default=list)
    url: Mapped[str] = mapped_column(String(500))

    techniques: Mapped[list["AttackSoftwareTechnique"]] = relationship(
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="AttackSoftwareTechnique.technique_id",
    )


class AttackSoftwareTechnique(Base):
    """A technique an ATT&CK software entry is known to use, e.g. T1059.001 PowerShell."""

    __tablename__ = "attack_software_techniques"
    __table_args__ = (
        UniqueConstraint(
            "software_id", "technique_id", name="uq_attack_software_techniques_software_technique"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    software_id: Mapped[int] = mapped_column(
        ForeignKey("attack_software.id", ondelete="CASCADE"), index=True
    )
    technique_id: Mapped[str] = mapped_column(String(16))
    technique_name: Mapped[str] = mapped_column(String(255))
    url: Mapped[str] = mapped_column(String(500))
