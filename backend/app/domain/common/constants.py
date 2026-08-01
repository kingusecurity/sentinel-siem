"""Domain common constants for Sentinel SIEM.

Shared constants used across the domain layer.
No infrastructure dependencies.
"""

from __future__ import annotations


# Version
DOMAIN_VERSION = "0.2.0"

# Limits
MAX_NAME_LENGTH = 255
MAX_DESCRIPTION_LENGTH = 4096
MAX_URL_LENGTH = 2048
MAX_EMAIL_LENGTH = 320
MAX_HOSTNAME_LENGTH = 253
MAX_IP_LENGTH = 45
MAX_MAC_LENGTH = 17

# Risk Score Range
RISK_SCORE_MIN = 0.0
RISK_SCORE_MAX = 100.0

# Risk Score Thresholds
RISK_SCORE_LOW = 25.0
RISK_SCORE_MEDIUM = 50.0
RISK_SCORE_HIGH = 75.0
RISK_SCORE_CRITICAL = 90.0

# Severity Levels
SEVERITY_NONE = 0
SEVERITY_INFO = 1
SEVERITY_LOW = 2
SEVERITY_MEDIUM = 3
SEVERITY_HIGH = 4
SEVERITY_CRITICAL = 5

# Port Range
PORT_MIN = 0
PORT_MAX = 65535

# Pagination Defaults
DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100

# Time Zones
UTC timezone = "UTC"
