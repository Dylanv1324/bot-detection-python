"""
Bot detection protocol package exposing the public interface.
Author: Dylan Van Niekerk
"""

from .models import DetectionResult, RequestEvent
from .protocol import BotDetectionProtocol

__all__ = [
    "BotDetectionProtocol",
    "DetectionResult",
    "RequestEvent",
]
