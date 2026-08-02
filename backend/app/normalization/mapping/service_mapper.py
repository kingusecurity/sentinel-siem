"""Service Mapper for Sentinel SIEM.

Service name normalization and mapping.
"""

from __future__ import annotations

import structlog

logger = structlog.get_logger()


class ServiceMapper:
    """Service mapper.

    Maps service names to canonical forms.

    Example:
        mapper = ServiceMapper()
        service = mapper.map("http")
    """

    STANDARD_MAP: dict[str, str] = {
        "http": "http",
        "https": "https",
        "ftp": "ftp",
        "sftp": "sftp",
        "ssh": "ssh",
        "telnet": "telnet",
        "smtp": "smtp",
        "pop3": "pop3",
        "imap": "imap",
        "dns": "dns",
        "dhcp": "dhcp",
        "snmp": "snmp",
        "syslog": "syslog",
        "ntp": "ntp",
        "radius": "radius",
        "tacacs": "tacacs",
        "rdp": "rdp",
        "vnc": "vnc",
        "mysql": "mysql",
        "postgresql": "postgresql",
        "redis": "redis",
        "mongodb": "mongodb",
        "ldap": "ldap",
        "ldaps": "ldaps",
        "kerberos": "kerberos",
        "smb": "smb",
        "netbios": "netbios",
        "winrm": "winrm",
        "wmi": "wmi",
        "ssl": "ssl",
        "tls": "tls",
        "ipsec": "ipsec",
        "openvpn": "openvpn",
        "wireguard": "wireguard",
    }

    # Service categories
    SERVICE_CATEGORIES: dict[str, str] = {
        "http": "web",
        "https": "web",
        "ftp": "file_transfer",
        "sftp": "file_transfer",
        "ssh": "remote_access",
        "telnet": "remote_access",
        "smtp": "email",
        "pop3": "email",
        "imap": "email",
        "dns": "name_resolution",
        "dhcp": "network",
        "snmp": "monitoring",
        "syslog": "logging",
        "ntp": "time",
        "rdp": "remote_access",
        "vnc": "remote_access",
        "mysql": "database",
        "postgresql": "database",
        "redis": "database",
        "mongodb": "database",
        "ldap": "authentication",
        "ldaps": "authentication",
        "kerberos": "authentication",
        "smb": "file_sharing",
        "netbios": "file_sharing",
    }

    # Common service aliases
    ALIASES: dict[str, str] = {
        "www": "http",
        "web": "http",
        "webserver": "http",
        "web server": "http",
        "secure web": "https",
        "secure http": "https",
        "mail": "smtp",
        "email": "smtp",
        "mssql": "mssql",
        "ms-sql": "mssql",
        "microsoft sql": "mssql",
        "oracle": "oracle",
        "oracle db": "oracle",
        "db": "database",
        "database": "database",
    }

    def __init__(self, custom_map: dict[str, str] | None = None) -> None:
        """Initialize mapper.

        Args:
            custom_map: Custom service mappings.
        """
        self._map = {**self.STANDARD_MAP}
        if custom_map:
            self._map.update(custom_map)

    def map(self, service: str | None) -> str:
        """Map service to canonical form.

        Args:
            service: Service name.

        Returns:
            Canonical service name.
        """
        if service is None:
            return "unknown"

        # Convert to string and normalize
        service_str = service.strip().lower()

        # Direct lookup
        if service_str in self._map:
            return self._map[service_str]

        # Check aliases
        if service_str in self.ALIASES:
            return self.ALIASES[service_str]

        # Return normalized string
        return service_str

    def get_category(self, service: str) -> str:
        """Get service category.

        Args:
            service: Service name.

        Returns:
            Service category.
        """
        normalized = self.map(service)
        return self.SERVICE_CATEGORIES.get(normalized, "other")

    def get_common_services(self) -> list[str]:
        """Get list of common services.

        Returns:
            List of common service names.
        """
        return list(self.STANDARD_MAP.keys())

    def is_web_service(self, service: str) -> bool:
        """Check if service is a web service.

        Args:
            service: Service name.

        Returns:
            True if web service.
        """
        category = self.get_category(service)
        return category == "web"
