"""
Demonstration script for the bot detection protocol.
Author: Dylan Van Niekerk
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import random
import uuid

from bot_detection import BotDetectionProtocol, RequestEvent


def simulate() -> None:
    base_time = datetime.now(timezone.utc)
    protocol = BotDetectionProtocol()
    actors = [
        HumanActor(user_id="user-hiker", session_id="sess-1"),
        HumanActor(user_id="user-designer", session_id="sess-2"),
        BotActor(user_id="bot-harvester", session_id="sess-b1"),
        BotActor(user_id="bot-headless", session_id="sess-b2"),
    ]

    for i in range(40):
        actor = random.choice(actors)
        event = actor.emit_event(base_time + timedelta(seconds=i * random.randint(4, 20)))
        result = protocol.evaluate(event)
        print(
            f"{event.event_id} | {actor.__class__.__name__:<12} "
            f"| score={result.risk_score:.2f} level={result.risk_level:<9} action={result.recommended_action}"
        )
        if result.rule_evaluations:
            top_rule = max(result.rule_evaluations, key=lambda r: r.score)
            print(f"    dominant rule: {top_rule.name} ({top_rule.score:.2f}) -> {', '.join(top_rule.reasons) or 'n/a'}")


class HumanActor:
    def __init__(self, *, user_id: str, session_id: str) -> None:
        self.user_id = user_id
        self.session_id = session_id
        self.ip = f"203.0.113.{random.randint(1, 200)}"
        self.device_id = f"device-{uuid.uuid4()}"

    def emit_event(self, timestamp: datetime) -> RequestEvent:
        path = random.choice(["/home", "/browse", "/product", "/cart"])
        headers = {
            "accept-language": "en-US,en;q=0.9",
            "sec-ch-ua": '"Not.A/Brand";v="8", "Chromium";v="120"',
            "sec-fetch-mode": "navigate",
            "upgrade-insecure-requests": "1",
        }
        return RequestEvent(
            event_id=f"evt-{uuid.uuid4()}",
            timestamp=timestamp,
            user_id=self.user_id,
            session_id=self.session_id,
            ip=self.ip,
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 13_2_1) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0 Safari/537.36",
            path=path,
            method="GET",
            headers=headers,
            referer="/home" if path != "/home" else None,
            device_id=self.device_id,
            accepts_language="en-US",
            payload_size=random.randint(500, 5000),
            response_time_ms=random.randint(100, 450),
            location=(37.7749, -122.4194),
            tls_fingerprint="tls-chrome",
            fingerprint_hash=f"fp-{self.device_id}",
        )


class BotActor:
    def __init__(self, *, user_id: str, session_id: str) -> None:
        self.user_id = user_id
        self.session_id = session_id
        self.device_counter = 0

    def emit_event(self, timestamp: datetime) -> RequestEvent:
        self.device_counter += 1
        ip = random.choice(["198.51.100.24", "198.51.100.25", "198.51.100.30"])
        headers = {
            "accept": "*/*",
            "sec-fetch-mode": "navigate",
        }
        return RequestEvent(
            event_id=f"evt-{uuid.uuid4()}",
            timestamp=timestamp,
            user_id=self.user_id,
            session_id=self.session_id,
            ip=ip,
            user_agent=random.choice(
                [
                    "python-requests/2.28",
                    "curl/8.0",
                    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/118 Safari/537.36",
                ]
            ),
            path=random.choice(["/search", "/search", "/export", "/admin"]),
            method=random.choice(["GET", "POST"]),
            headers=headers,
            referer=None,
            device_id=f"bot-device-{self.device_counter}",
            accepts_language="",
            cookies_enabled=False,
            payload_size=random.randint(20_000, 70_000),
            response_time_ms=random.randint(30, 80),
            location=(random.uniform(40, 41), random.uniform(-75, -74)),
            tls_fingerprint=None,
            fingerprint_hash=None,
        )


if __name__ == "__main__":
    simulate()
