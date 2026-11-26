"""序列号工具的常见模块名；规范实现见 :mod:`dns_forwarder.zone_transfer`。"""
from .zone_transfer import *  # noqa: F401,F403
from .zone_transfer import (  # noqa: F401
    SERIAL_HALF,
    SERIAL_MOD,
    Serial,
    normalize_serial,
    serial_add,
    serial_cmp,
    serial_compare,
    serial_equal,
    serial_gt,
    serial_newer,
    serial_relation,
)

is_newer = serial_newer
compare = serial_compare
