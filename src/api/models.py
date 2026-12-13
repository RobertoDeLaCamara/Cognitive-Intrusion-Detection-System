"""SQLAlchemy ORM models."""

import enum
from sqlalchemy import (
    Column, Integer, String, Float, Boolean,
    DateTime, JSON, Enum as SAEnum, ForeignKey, Text,
)
from sqlalchemy.orm import declarative_base, relationship

from ..timeutils import utcnow

Base = declarative_base()


class SeverityLevel(str, enum.Enum):
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


class IncidentStatus(str, enum.Enum):
    OPEN         = "open"
    INVESTIGATING = "investigating"
    RESOLVED     = "resolved"
    CLOSED       = "closed"


class Alert(Base):
    __tablename__ = "alerts"

    id               = Column(Integer, primary_key=True, index=True)
    timestamp        = Column(DateTime, default=utcnow, index=True)
    src_ip           = Column(String(45), index=True)
    dst_ip           = Column(String(45), nullable=True)
    src_port         = Column(Integer, nullable=True)
    dst_port         = Column(Integer, nullable=True)
    protocol         = Column(Integer, nullable=True)   # IP proto number

    # Classification
    attack_type      = Column(String(100), nullable=True)  # from supervised engine
    severity         = Column(SAEnum(SeverityLevel), default=SeverityLevel.MEDIUM)

    # Ensemble
    ensemble_score   = Column(Float, nullable=True)
    engine_scores    = Column(JSON, nullable=True)   # {supervised, iforest, lstm, rules}
    triggered_rules  = Column(JSON, nullable=True)   # list of rule names

    # Where the alert came from: "detector" (capture pipeline) or "api" (POST /api/predict).
    # The Guardian only acts on sources listed in GUARDIAN_ALERT_SOURCES.
    source           = Column(String(20), nullable=False, default="detector", server_default="detector")

    # Raw features snapshot
    flow_features    = Column(JSON, nullable=True)
    host_features    = Column(JSON, nullable=True)
    payload_matches  = Column(JSON, nullable=True)

    # Workflow
    acknowledged     = Column(Boolean, default=False)
    label            = Column(String(10), nullable=True)   # analyst verdict: tp | fp | unknown (cnds#7)
    notes            = Column(Text, nullable=True)
    incident_id      = Column(Integer, ForeignKey("incidents.id"), nullable=True)

    # GeoIP enrichment (Phase 8)
    src_geo          = Column(JSON, nullable=True)   # {country, city, latitude, longitude}

    # MITRE ATT&CK mapping
    mitre_techniques = Column(JSON, nullable=True)   # [{id, name, tactic}, ...]

    # JA3 TLS fingerprint
    ja3_hash         = Column(String(32), nullable=True, index=True)
    ja3_string       = Column(Text, nullable=True)

    incident         = relationship("Incident", back_populates="alerts")


class Incident(Base):
    __tablename__ = "incidents"

    id          = Column(Integer, primary_key=True, index=True)
    title       = Column(String(255))
    description = Column(Text, nullable=True)
    status      = Column(SAEnum(IncidentStatus), default=IncidentStatus.OPEN)
    severity    = Column(SAEnum(SeverityLevel), default=SeverityLevel.MEDIUM)
    assigned_to = Column(String(100), nullable=True)
    created_at  = Column(DateTime, default=utcnow)
    updated_at  = Column(DateTime, default=utcnow, onupdate=utcnow)
    resolved_at = Column(DateTime, nullable=True)
    notes       = Column(Text, nullable=True)

    alerts      = relationship("Alert", back_populates="incident")


class SuppressionRule(Base):
    """Temporary alert suppression filter (Phase 8)."""
    __tablename__ = "suppression_rules"

    id          = Column(Integer, primary_key=True, index=True)
    src_ip      = Column(String(45), nullable=True)
    dst_ip      = Column(String(45), nullable=True)
    src_port    = Column(Integer, nullable=True)
    dst_port    = Column(Integer, nullable=True)
    attack_type = Column(String(100), nullable=True)
    min_severity = Column(String(20), nullable=True)
    reason      = Column(Text, nullable=True)
    created_at  = Column(DateTime, default=utcnow)
    expires_at  = Column(DateTime, nullable=False, index=True)


class HostProfile(Base):
    """One row per LAN host seen by the capture pipeline (asset inventory, cnds#13)."""
    __tablename__ = "host_profiles"

    id             = Column(Integer, primary_key=True, index=True)
    ip             = Column(String(45), unique=True, index=True, nullable=False)
    first_seen     = Column(DateTime, default=utcnow, nullable=False)
    last_seen      = Column(DateTime, default=utcnow, index=True, nullable=False)
    flows_out      = Column(Integer, default=0, nullable=False)   # flows it initiated
    flows_in       = Column(Integer, default=0, nullable=False)   # flows it received
    listen_ports   = Column(JSON, nullable=True)                  # ports it was reached on (capped)
    out_ports      = Column(JSON, nullable=True)                  # ports it connected to (capped)
    peers          = Column(JSON, nullable=True)                  # distinct peer IPs (capped)
    classification = Column(String(20), default="unknown", index=True, nullable=False)


class MitigationStatus(str, enum.Enum):
    PENDING   = "pending"
    CONFIRMED = "confirmed"
    UNDONE    = "undone"
    EXPIRED   = "expired"


class MitigationAction(Base):
    """Guardian auto-response action taken against a src_ip (Phase 10)."""
    __tablename__ = "mitigation_actions"

    id          = Column(Integer, primary_key=True, index=True)
    src_ip      = Column(String(45), index=True)
    action_type = Column(String(50))    # e.g. "dns_block"
    backend     = Column(String(50))    # e.g. "adguard"
    status      = Column(SAEnum(MitigationStatus), default=MitigationStatus.PENDING)
    reason      = Column(Text, nullable=True)
    alert_id    = Column(Integer, ForeignKey("alerts.id"), nullable=True)
    # naive UTC: asyncpg (used by the guardian's async session) rejects
    # tz-aware datetimes bound against a "timestamp without time zone" column.
    created_at  = Column(DateTime, default=utcnow)
    expires_at  = Column(DateTime, nullable=True, index=True)   # null once confirmed permanent
    resolved_at = Column(DateTime, nullable=True)

    alert       = relationship("Alert")


class GuardianState(Base):
    """Runtime pause switch for the Guardian (single row, id=1).

    GUARDIAN_ENABLED decides whether the Guardian loops run at all; this row lets an
    operator pause new auto-blocks from the dashboard without restarting the API.
    Stored in the database so a pause survives an API restart. No row = not paused.
    """
    __tablename__ = "guardian_state"

    id         = Column(Integer, primary_key=True)
    paused     = Column(Boolean, nullable=False, default=False)
    changed_at = Column(DateTime, default=utcnow)
    changed_by = Column(String(100), nullable=True)
    reason     = Column(Text, nullable=True)


class TriageAnnotation(Base):
    """Advisory verdict written by the triage agent (MCP roadmap phase 2).

    The agent annotates; it never acts. Nothing in CNDS reads this table to
    make a decision: acknowledgement stays a human action, and the Guardian
    remains the only actuator. Rows are append-only so every model output is
    kept for audit and for measuring agreement with analysts.
    """
    __tablename__ = "triage_annotations"

    id             = Column(Integer, primary_key=True, index=True)
    alert_id       = Column(Integer, ForeignKey("alerts.id"), nullable=False, index=True)
    created_at     = Column(DateTime, default=utcnow, index=True)
    status         = Column(String(20), default="ok")    # ok | invalid_output | backend_error
    mode           = Column(String(20), nullable=True)   # workflow | agent
    verdict        = Column(String(30), nullable=True)   # likely_malicious | likely_benign | needs_human
    model_verdict  = Column(String(30), nullable=True)   # verdict before policy guards
    confidence     = Column(Float, nullable=True)
    recommendation = Column(String(30), nullable=True)
    summary        = Column(Text, nullable=True)
    evidence       = Column(JSON, nullable=True)
    policy_notes   = Column(JSON, nullable=True)         # guards that changed the output
    model          = Column(String(100), nullable=True)
    cost_usd       = Column(Float, nullable=True)
    duration_ms    = Column(Integer, nullable=True)
    error          = Column(Text, nullable=True)

    alert          = relationship("Alert")


class User(Base):
    """User accounts for JWT authentication."""
    __tablename__ = "users"

    id            = Column(Integer, primary_key=True, index=True)
    username      = Column(String(100), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role          = Column(String(20), default="viewer")  # admin, analyst, viewer
    is_active     = Column(Boolean, default=True)
    created_at    = Column(DateTime, default=utcnow)
