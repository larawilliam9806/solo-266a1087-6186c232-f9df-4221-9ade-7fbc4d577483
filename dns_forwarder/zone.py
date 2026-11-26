"""兼容入口：区模型 / 序列号逻辑的常见模块名之一。

规范实现见 :mod:`dns_forwarder.zone_transfer`。
"""
from .zone_transfer import *  # noqa: F401,F403
from .zone_transfer import (  # noqa: F401
    DEFAULT_ZONE_NAME,
    SERIAL_HALF,
    SERIAL_MOD,
    SecondaryZone,
    Serial,
    SoaInfo,
    ZoneSnapshot,
    ZoneValidationError,
    normalize_serial,
    serial_add,
    serial_compare,
    serial_equal,
    serial_gt,
    serial_newer,
    serial_relation,
    read_zone_file,
    validate_axfr_rrs,
)

# 额外常见别名
Zone = ZoneSnapshot
ZoneModel = ZoneSnapshot
Replica = ZoneSnapshot
