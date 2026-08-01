"""Unit of Work interfaces for Sentinel SIEM.

Interfaces for managing transactions and aggregate persistence.
No infrastructure dependencies.
"""

from app.application.unit_of_work.unit_of_work import IUnitOfWork
from app.application.unit_of_work.transaction import (
    TransactionPort,
    TransactionManagerPort,
    TransactionIsolationLevel,
    TransactionOptions,
)

__all__ = [
    "IUnitOfWork",
    "TransactionPort",
    "TransactionManagerPort",
    "TransactionIsolationLevel",
    "TransactionOptions",
]
