"""Protocol Mapper for Sentinel SIEM.

Protocol name normalization and mapping.
"""

from __future__ import annotations

import structlog

logger = structlog.get_logger()


class ProtocolMapper:
    """Protocol mapper.

    Maps protocol names to canonical forms.

    Example:
        mapper = ProtocolMapper()
        protocol = mapper.map("tcp")
    """

    STANDARD_MAP: dict[str, str] = {
        "tcp": "tcp",
        "6": "tcp",
        "udp": "udp",
        "17": "udp",
        "icmp": "icmp",
        "1": "icmp",
        "igmp": "igmp",
        "2": "igmp",
        "ipip": "ipip",
        "4": "ipip",
        "sctp": "sctp",
        "132": "sctp",
        "gre": "gre",
        "47": "gre",
        "esp": "esp",
        "50": "esp",
        "ah": "ah",
        "51": "ah",
        "ospf": "ospf",
        "pim": "pim",
        "vrrp": "vrrp",
        "vxlan": "vxlan",
        "geneve": "geneve",
        "stt": "stt",
        "nsh": "nsh",
    }

    # Common protocol aliases
    ALIASES: dict[str, str] = {
        "http": "tcp",
        "https": "tcp",
        "ftp": "tcp",
        "sftp": "tcp",
        "ssh": "tcp",
        "telnet": "tcp",
        "smtp": "tcp",
        "pop3": "tcp",
        "imap": "tcp",
        "dns": "udp",
        "dhcp": "udp",
        "snmp": "udp",
        "syslog": "udp",
        "ntp": "udp",
        "radius": "udp",
        "tacacs": "tcp",
        "rdp": "tcp",
        "vnc": "tcp",
        "mysql": "tcp",
        "postgresql": "tcp",
        "redis": "tcp",
        "mongodb": "tcp",
        "ldap": "tcp",
        "ldaps": "tcp",
        "kerberos": "tcp",
        "smb": "tcp",
        "netbios": "tcp",
        "winrm": "tcp",
        "wmi": "tcp",
    }

    # Transport protocols
    TRANSPORT_PROTOCOLS: set[str] = {
        "tcp", "udp", "sctp", "dccp", "rsvp", "gre", "icmp", "igmp",
    }

    def __init__(self, custom_map: dict[str, str] | None = None) -> None:
        """Initialize mapper.

        Args:
            custom_map: Custom protocol mappings.
        """
        self._map = {**self.STANDARD_MAP}
        if custom_map:
            self._map.update(custom_map)

    def map(self, protocol: str | int | None) -> str:
        """Map protocol to canonical form.

        Args:
            protocol: Protocol value.

        Returns:
            Canonical protocol name.
        """
        if protocol is None:
            return "unknown"

        # Convert to string
        protocol_str = str(protocol).strip().lower()

        # Direct lookup
        if protocol_str in self._map:
            return self._map[protocol_str]

        # Check aliases
        if protocol_str in self.ALIASES:
            return self.ALIASES[protocol_str]

        # Return normalized string
        return protocol_str

    def is_transport_protocol(self, protocol: str) -> bool:
        """Check if protocol is a transport protocol.

        Args:
            protocol: Protocol name.

        Returns:
            True if transport protocol.
        """
        normalized = self.map(protocol)
        return normalized in self.TRANSPORT_PROTOCOLS

    def get_transport_layer(self, protocol: str) -> str:
        """Get transport layer for protocol.

        Args:
            protocol: Protocol name.

        Returns:
            Transport layer name.
        """
        normalized = self.map(protocol)
        if normalized in self.TRANSPORT_PROTOCOLS:
            return normalized
        return "unknown"

    def get_application_protocol(self, protocol: str) -> str:
        """Get application protocol name.

        Args:
            protocol: Protocol name.

        Returns:
            Application protocol name.
        """
        protocol_str = str(protocol).strip().lower()
        if protocol_str in self.ALIASES:
            return protocol_str
        return "unknown"
