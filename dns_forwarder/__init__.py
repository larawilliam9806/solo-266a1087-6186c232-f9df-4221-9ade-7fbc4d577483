"""内网 DNS 转发演示应用。"""

__version__ = "2.0.0"

from .zone_transfer import (  # noqa: F401
    SERIAL_HALF,
    SecondaryZone,
    Serial,
    ZoneSnapshot,
    axfr_via_tcp,
    serial_compare,
    serial_newer,
    serial_relation,
)

__all__ = [
    "SecondaryZone",
    "ZoneSnapshot",
    "Serial",
    "serial_newer",
    "serial_compare",
    "serial_relation",
    "SERIAL_HALF",
    "axfr_via_tcp",
]
