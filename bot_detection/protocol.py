"""
Core implementation of the bot detection protocol.
Author: Dylan Van Niekerk
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
import math
from typing import Callable, Deque, Dict, Iterable, List, Optional

from .models import DetectionResult, RequestEvent, RuleEvaluation
from .signals import SignalExtractor


def _default_reputation(_: str) -> float:
    return 0.35


@dataclass
class Rule:
    name: str
    weight: float
    evaluator: Callable[[RequestEvent, Dict[str, float]], RuleEvaluation]

    def run(self, event: RequestEvent, signals: Dict[str, float]) -> RuleEvaluation:
        return self.evaluator(event, signals)


class EventHistory:
    """
    Sliding window of recent events with helper aggregations.
    """

    def __init__(self, horizon: timedelta) -> None:
        self.horizon = horizon
        self._events: Deque[RequestEvent] = deque()
        self._reference_time: Optional[datetime] = None

    def set_reference_time(self, timestamp: datetime) -> None:
        self._reference_time = timestamp

    def clear_reference_time(self) -> None:
        self._reference_time = None

    def add(self, event: RequestEvent) -> None:
        self._events.append(event)
        self._trim(event.timestamp)

    def rate(self, attr: str, value: str, window: timedelta) -> float:
        reference = self._reference_time or self._latest_timestamp() or datetime.utcnow()
        cutoff = reference - window
        count = 0
        duration_minutes = max(window.total_seconds() / 60, 0.01)
        for event in reversed(self._events):
            if event.timestamp < cutoff:
                break
            if getattr(event, attr, None) == value:
                count += 1
        return count / duration_minutes

    def global_rate(self, window: timedelta) -> float:
        reference = self._reference_time or self._latest_timestamp() or datetime.utcnow()
        cutoff = reference - window
        count = 0
        duration_minutes = max(window.total_seconds() / 60, 0.01)
        for event in reversed(self._events):
            if event.timestamp < cutoff:
                break
            count += 1
        return count / duration_minutes

    def switch_rate(self, key_attr: str, key_value: str, observed_attr: str, window: timedelta) -> float:
        reference = self._reference_time or self._latest_timestamp() or datetime.utcnow()
        cutoff = reference - window
        relevant: List[RequestEvent] = []
        for event in reversed(self._events):
            if event.timestamp < cutoff:
                break
            if getattr(event, key_attr, None) == key_value:
                relevant.append(event)

        if len(relevant) <= 1:
            return 0.0

        switches = 0
        prev_value = getattr(relevant[0], observed_attr, None)
        for event in relevant[1:]:
            current = getattr(event, observed_attr, None)
            if current != prev_value:
                switches += 1
                prev_value = current

        return switches / (len(relevant) - 1)

    def last_event_for(self, attr: str, value: str) -> Optional[RequestEvent]:
        for event in reversed(self._events):
            if getattr(event, attr, None) == value:
                return event
        return None

    def iter_recent(
        self,
        *,
        window: timedelta,
        predicate: Optional[Callable[[RequestEvent], bool]] = None,
    ) -> Iterable[RequestEvent]:
        reference = self._reference_time or self._latest_timestamp() or datetime.utcnow()
        cutoff = reference - window
        for event in reversed(self._events):
            if event.timestamp < cutoff:
                break
            if predicate is None or predicate(event):
                yield event

    def _trim(self, current_time: datetime) -> None:
        cutoff = current_time - self.horizon
        while self._events and self._events[0].timestamp < cutoff:
            self._events.popleft()

    def _latest_timestamp(self) -> Optional[datetime]:
        return self._events[-1].timestamp if self._events else None


class BotDetectionProtocol:
    """
    Multi-layer bot detection orchestrator.
    """

    DEFAULT_THRESHOLDS = {"monitor": 0.45, "challenge": 0.65, "block": 0.85}

    def __init__(
        self,
        *,
        history_horizon: timedelta = timedelta(minutes=30),
        thresholds: Optional[Dict[str, float]] = None,
        reputation_lookup: Optional[Callable[[str], float]] = None,
    ) -> None:
        self.history = EventHistory(history_horizon)
        self.thresholds = thresholds or self.DEFAULT_THRESHOLDS
        self.reputation_lookup = reputation_lookup or _default_reputation
        self.rules: List[Rule] = [
            Rule("velocity-pressure", 0.25, self._velocity_rule),
            Rule("fingerprint-integrity", 0.2, self._fingerprint_rule),
            Rule("automation-surface", 0.2, self._automation_rule),
            Rule("geo-consistency", 0.15, self._geo_rule),
            Rule("session-drift", 0.1, self._session_rule),
            Rule("resource-pressure", 0.1, self._payload_rule),
        ]

    def evaluate(self, event: RequestEvent) -> DetectionResult:
        self.history.set_reference_time(event.timestamp)
        signals = SignalExtractor(self.history).derive(event)
        signals["ip_reputation"] = max(0.0, min(1.0, self.reputation_lookup(event.ip)))
        rule_results = [rule.run(event, signals) for rule in self.rules]
        risk = min(1.0, sum(rule.weight * result.score for rule, result in zip(self.rules, rule_results)))
        risk_level, action = self._classify(risk, signals)
        result = DetectionResult(
            risk_score=risk,
            risk_level=risk_level,
            recommended_action=action,
            rule_evaluations=rule_results,
            enriched_signals=signals,
        )
        self.history.clear_reference_time()
        self.history.add(event)
        return result

    # Rule implementations -------------------------------------------------
    def _velocity_rule(self, _: RequestEvent, signals: Dict[str, float]) -> RuleEvaluation:
        velocity = signals["velocity_pressure"]
        switches = signals["session_ip_switch_rate"]
        score = min(1.0, 0.7 * velocity + 0.3 * switches)
        reasons = []
        if velocity > 1.0:
            reasons.append("velocity exceeds adaptive baseline")
        if switches > 0.3:
            reasons.append("session rotates IPs unusually fast")
        return RuleEvaluation("velocity-pressure", score, reasons, {"velocity": velocity, "switches": switches})

    def _fingerprint_rule(self, _: RequestEvent, signals: Dict[str, float]) -> RuleEvaluation:
        entropy = signals["fingerprint_entropy"]
        score = max(0.0, 1.2 - entropy / 2.5)
        reasons = []
        if entropy < 2.0:
            reasons.append("low fingerprint entropy looks synthetic")
        return RuleEvaluation("fingerprint-integrity", min(score, 1.0), reasons, {"entropy": entropy})

    def _automation_rule(self, _: RequestEvent, signals: Dict[str, float]) -> RuleEvaluation:
        surface = signals["automation_surface"]
        header_anomaly = signals["header_anomaly"]
        score = min(1.0, surface + 0.5 * header_anomaly)
        reasons = []
        if surface > 0.4:
            reasons.append("automation hints inside user agent/headers")
        if header_anomaly > 0.4:
            reasons.append("header constellation mismatches browsers")
        rep = signals["ip_reputation"]
        score = min(1.0, score * 0.7 + rep * 0.3)
        if rep > 0.6:
            reasons.append("IP reputation indicates prior abuse")
        return RuleEvaluation(
            "automation-surface",
            score,
            reasons,
            {"surface": surface, "header_anomaly": header_anomaly, "ip_reputation": rep},
        )

    def _geo_rule(self, _: RequestEvent, signals: Dict[str, float]) -> RuleEvaluation:
        velocity = signals["geo_velocity_kmh"]
        gap = signals["session_gap_seconds"]
        if math.isinf(gap):
            normalized_gap = 0.0
        else:
            normalized_gap = min(1.0, max(0.0, (300 - gap) / 300))
        score = min(1.0, (velocity / 900) + 0.5 * normalized_gap)
        reasons = []
        if velocity > 900:
            reasons.append("impossible travel speed between requests")
        if normalized_gap > 0.6:
            reasons.append("successive events too close together")
        return RuleEvaluation(
            "geo-consistency",
            score,
            reasons,
            {"geo_velocity_kmh": velocity, "session_gap_seconds": gap},
        )

    def _session_rule(self, _: RequestEvent, signals: Dict[str, float]) -> RuleEvaluation:
        device_switch = signals["device_switch_rate"]
        endpoint_novelty = signals["endpoint_novelty"]
        score = min(1.0, 0.6 * device_switch + 0.4 * endpoint_novelty)
        reasons = []
        if device_switch > 0.2:
            reasons.append("user rotates device identifiers unusually fast")
        if endpoint_novelty > 0.5:
            reasons.append("navigating to endpoints unseen in session")
        return RuleEvaluation(
            "session-drift",
            score,
            reasons,
            {"device_switch_rate": device_switch, "endpoint_novelty": endpoint_novelty},
        )

    def _payload_rule(self, _: RequestEvent, signals: Dict[str, float]) -> RuleEvaluation:
        payload = signals["payload_pressure"]
        score = payload
        reasons = []
        if payload > 0.5:
            reasons.append("resource intensive request from suspicious session")
        return RuleEvaluation("resource-pressure", score, reasons, {"payload_pressure": payload})

    # ----------------------------------------------------------------------
    def _classify(self, risk: float, signals: Dict[str, float]) -> tuple[str, str]:
        if risk >= self.thresholds["block"]:
            return "critical", "block"
        if risk >= self.thresholds["challenge"]:
            return "high", "challenge"
        if risk >= self.thresholds["monitor"]:
            if signals.get("signal_confidence", 0) < 0.5:
                return "observe", "log"
            return "elevated", "step-up-auth"
        return "normal", "allow"


__all__ = ["BotDetectionProtocol", "EventHistory"]
