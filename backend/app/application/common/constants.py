"""Application Layer constants for Sentinel SIEM.

Shared constants for the application layer.
No infrastructure dependencies.
"""

from __future__ import annotations


# Application Version
APPLICATION_VERSION = "0.2.0"

# Pagination Defaults
DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
DEFAULT_PAGE_NUMBER = 1

# Sort Directions
SORT_ASC = "asc"
SORT_DESC = "desc"

# Command Results
COMMAND_SUCCESS = "Command executed successfully"
COMMAND_FAILED = "Command execution failed"

# Query Results
QUERY_SUCCESS = "Query executed successfully"
QUERY_FAILED = "Query execution failed"

# Validation
MAX_BATCH_SIZE = 1000
MAX_COMMAND_TIMEOUT_SECONDS = 30
MAX_QUERY_TIMEOUT_SECONDS = 60

# Events
EVENT_PUBLISH_TIMEOUT_SECONDS = 10
EVENT_RETRY_ATTEMPTS = 3
EVENT_RETRY_DELAY_SECONDS = 1

# Pipeline
PIPELINE_TIMEOUT_SECONDS = 30
VALIDATION_PIPELINE_ORDER = 100
AUTHORIZATION_PIPELINE_ORDER = 200
LOGGING_PIPELINE_ORDER = 300
PERFORMANCE_PIPELINE_ORDER = 400
TRANSACTION_PIPELINE_ORDER = 500
EXCEPTION_PIPELINE_ORDER = 600

# Transaction Isolation Levels
ISOLATION_READ_COMMITTED = "read_committed"
ISOLATION_REPEATABLE_READ = "repeatable_read"
ISOLATION_SERIALIZABLE = "serializable"
