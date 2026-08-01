"""Mediator pattern implementation for Sentinel SIEM.

Decouples senders from handlers via a central mediator.
No infrastructure dependencies.
"""

from app.application.mediator.mediator import IMediator
from app.application.mediator.dispatcher import IDispatcher
from app.application.mediator.registry import HandlerRegistry

__all__ = [
    "IMediator",
    "IDispatcher",
    "HandlerRegistry",
]
