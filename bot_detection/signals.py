"""
Signal extraction utilities that transform raw events and history into numerical
features for the detection protocol.
Author: Dylan Van Niekerk
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
import math
from typing import Callable, Dict, Iterable, Optional, Protocol

from .models import RequestEvent


class HistoryView(Protocol):
    """
    Lightweight interface exposed by the event history for feature extraction.
    """

    def rate(self, attr: str, value: str, window: timedelta) -> float:  # pragma: no cover - protocol
        ...

    def global_rate(self, window: timedelta) -> float:  # pragma: no cover - protocol
        ...

    def switch_rate(
        self, key_attr: str, key_value: str, observed_attr: str, window: timedelta
    ) -> float:  # pragma: no cover - protocol
        ...

    def last_event_for(self, attr: str, value: str) -> Optional[RequestEvent]:  # pragma: no cover - protocol
        ...

    def iter_recent(
        self,
        *,
        window: timedelta,
        predicate: Optional[Callable[[RequestEvent], bool]] = None,
    ) -> Iterable[RequestEvent]:  # pragma: no cover - protocol
        ...


class SignalExtractor:
    """
    Produces normalized signals for a request event.
    """

    def __init__(self, history: HistoryView):
        self.history = history

    def derive(self, event: RequestEvent) -> Dict[str, float]:
        window_short = timedelta(minutes=1)
        window_mid = timedelta(minutes=5)
        window_long = timedelta(minutes=30)

        user_rate = self.history.rate("user_id", event.user_id, window_short)
        ip_rate = self.history.rate("ip", event.ip, window_short)
        global_rate = max(self.history.global_rate(window_short), 0.01)
        session_switch_rate = self.history.switch_rate("session_id", event.session_id, "ip", window_mid)
        device_switch_rate = self.history.switch_rate("user_id", event.user_id, "device_id", window_long)

        prev_session_event = self.history.last_event_for("session_id", event.session_id)
        prev_user_event = self.history.last_event_for("user_id", event.user_id)

        signals = {
            "user_velocity": user_rate,
            "ip_velocity": ip_rate,
            "global_velocity": global_rate,
            "velocity_ratio": min((user_rate + ip_rate) / (global_rate * 2), 5.0),
            "session_ip_switch_rate": session_switch_rate,
            "device_switch_rate": device_switch_rate,
            "fingerprint_entropy": fingerprint_entropy(event),
            "automation_surface": automation_surface_score(event),
            "header_anomaly": header_consistency_score(event),
            "geo_velocity_kmh": geo_velocity(prev_session_event, event),
            "navigation_anomaly": navigation_anomaly(prev_session_event, event),
            "session_gap_seconds": session_gap(prev_session_event, event),
            "user_gap_seconds": session_gap(prev_user_event, event),
            "payload_pressure": payload_pressure(event),
            "endpoint_novelty": endpoint_novelty(event, self.history, window_mid),
            "signal_confidence": signal_confidence(event),
        }

        signals["velocity_pressure"] = min(
            (signals["user_velocity"] + signals["ip_velocity"]) / max(0.01, signals["global_velocity"] * 2), 3.0
        )

        return signals


def fingerprint_entropy(event: RequestEvent) -> float:
    """
    Estimate the entropy of the reported device/browser fingerprint.
    Lower values typically indicate automation frameworks.
    """

    fingerprint_components = [
        event.user_agent or "",
        event.headers.get("accept-language", ""),
        event.headers.get("accept", ""),
        event.headers.get("sec-ch-ua", ""),
        event.headers.get("sec-ch-ua-platform", ""),
        event.tls_fingerprint or "",
        event.fingerprint_hash or "",
    ]
    component_entropies = [_shannon_entropy(component.lower()) for component in fingerprint_components if component]

    if not component_entropies:
        return 0.0

    return sum(component_entropies) / len(component_entropies)


def automation_surface_score(event: RequestEvent) -> float:
    """
    Heuristic for direct automation hints exposed by headers and user agent.
    """

    user_agent = (event.user_agent or "").lower()
    automation_keywords = [
        "bot",
        "spider",
        "crawler",
        "headless",
        "python-requests",
        "scrapy",
        "curl",
        "wget",
        "httpclient",
        "phantomjs",
    ]
    score = 0.0

    if any(keyword in user_agent for keyword in automation_keywords):
        score += 0.6

    if not event.cookies_enabled:
        score += 0.1

    if "sec-ch-ua" not in event.headers:
        score += 0.1

    if event.headers.get("sec-fetch-site") == "none":
        score += 0.1

    if event.headers.get("accept-language", "") == "":
        score += 0.1

    return min(score, 1.0)


def header_consistency_score(event: RequestEvent) -> float:
    """
    Evaluate whether header constellation aligns with real browsers.
    """

    inconsistencies = 0
    checks = 5

    accept_language = event.headers.get("accept-language")
    if accept_language and "_" in accept_language and "-" not in accept_language:
        inconsistencies += 1

    if event.headers.get("upgrade-insecure-requests") not in (None, "1"):
        inconsistencies += 1

    if event.headers.get("sec-fetch-mode") == "navigate" and event.method == "POST" and not event.referer:
        inconsistencies += 1

    if event.headers.get("accept", "").startswith("*/*"):
        inconsistencies += 1

    if not event.headers.get("user-agent"):
        inconsistencies += 2

    return min(inconsistencies / checks, 1.0)


def geo_velocity(previous: Optional[RequestEvent], current: RequestEvent) -> float:
    """
    Estimate the travel velocity between two events in km/h.
    """

    if not previous or not previous.location or not current.location:
        return 0.0

    distance_km = _haversine(previous.location, current.location)
    elapsed = (current.timestamp - previous.timestamp).total_seconds() / 3600
    if elapsed <= 0:
        return 0.0

    return distance_km / elapsed


def navigation_anomaly(previous: Optional[RequestEvent], current: RequestEvent) -> float:
    """
    Detect abrupt jumps in navigation flows.
    """

    if previous is None:
        return 0.0

    if current.referer and current.referer.endswith(previous.path):
        return 0.0

    if previous.path == current.path and current.method == "POST":
        return 0.2

    return 0.7


def session_gap(previous: Optional[RequestEvent], current: RequestEvent) -> float:
    if not previous:
        return float("inf")

    return max((current.timestamp - previous.timestamp).total_seconds(), 0.0)


def payload_pressure(event: RequestEvent) -> float:
    """
    Approximate the pressure the request places on backend services.
    """

    if not event.response_time_ms:
        return 0.0

    payload_factor = math.log1p(event.payload_size or 0) / 10
    latency_factor = min(event.response_time_ms / 1000, 1.0)
    return min(payload_factor + latency_factor, 1.0)


def endpoint_novelty(event: RequestEvent, history: HistoryView, window: timedelta) -> float:
    """
    Score how rare the current endpoint is for the actor.
    """

    def predicate(e: RequestEvent) -> bool:
        return e.user_id == event.user_id

    recent_paths = [item.path for item in history.iter_recent(window=window, predicate=predicate)]
    if not recent_paths:
        return 0.0

    rare_hits = sum(1 for path in recent_paths if path == event.path)
    ratio = rare_hits / len(recent_paths)
    return 1.0 - ratio


def signal_confidence(event: RequestEvent) -> float:
    coverage = 0
    checks = 4
    if event.user_agent:
        coverage += 1
    if event.headers:
        coverage += 1
    if event.location:
        coverage += 1
    if event.response_time_ms is not None:
        coverage += 1

    return coverage / checks


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0

    counts = Counter(text)
    total = sum(counts.values())
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _haversine(origin: tuple[float, float], destination: tuple[float, float]) -> float:
    """
    Compute distance between two lat/lon coordinates in kilometers.
    """

    lat1, lon1 = origin
    lat2, lon2 = destination
    radius = 6371  # Earth radius in km

    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)

    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2) ** 2
    )
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return radius * c
