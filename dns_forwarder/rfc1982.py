"""RFC 1982 序列号工具的常见模块名；实现见 :mod:`dns_forwarder.zone_transfer`。"""
from .zone_transfer import (  # noqa: F401
    SERIAL_HALF,
    SERIAL_MOD,
    SERIAL_BITS,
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

# 一些实现使用的小写 / 动词命名
is_newer = serial_newer
compare = serial_compare
newer = serial_newer
