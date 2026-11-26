"""兼容性转发模块：规范实现见 :mod:`dns_forwarder.zone_transfer`。"""
from .zone_transfer import *  # noqa: F401,F403
from . import zone_transfer as _impl  # noqa: F401

# 把规范模块里的全部公共名字（含别名）再暴露一次
for _name in dir(_impl):
    if not _name.startswith("_"):
        globals().setdefault(_name, getattr(_impl, _name))
