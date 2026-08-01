"""Unit of Work implementation for Sentinel SIEM.

SQLAlchemy-based Unit of Work for transaction management.
"""

from app.infrastructure.unit_of_work.sqlalchemy_uow import SqlAlchemyUnitOfWork

__all__ = [
    "SqlAlchemyUnitOfWork",
]
