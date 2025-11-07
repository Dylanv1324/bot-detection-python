"""
Data models shared across the bot detection protocol.
Author: Dylan Van Niekerk
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple


@dataclass(slots=True)
class RequestEvent:
    """
    Canonical event captured by the detection pipeline.
    """

    event_id: str
    timestamp: datetime
    user_id: str
    session_id: str
    ip: str
    user_agent: str
    path: str
    method: str
    headers: Dict[str, str] = field(default_factory=dict)
    referer: Optional[str] = None
    device_id: Optional[str] = None
    cookies_enabled: bool = True
    accepts_language: Optional[str] = None
    payload_size: int = 0
    response_time_ms: Optional[float] = None
    location: Optional[Tuple[float, float]] = None  # (lat, lon)
    tls_fingerprint: Optional[str] = None
    fingerprint_hash: Optional[str] = None
    custom_tags: Dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class RuleEvaluation:
    """
    Score emitted by a single rule inside the protocol.
    """

    name: str
    score: float
    reasons: List[str] = field(default_factory=list)
    signal_snapshot: Dict[str, float] = field(default_factory=dict)


@dataclass(slots=True)
class DetectionResult:
    """
    Aggregate output for an evaluated event.
    """

    risk_score: float
    risk_level: str
    recommended_action: str
    rule_evaluations: List[RuleEvaluation]
    enriched_signals: Dict[str, float]
