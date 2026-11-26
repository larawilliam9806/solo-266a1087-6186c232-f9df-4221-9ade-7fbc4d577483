"""备上游角色的兼容入口；实现见 :mod:`mock_upstream.server`。"""
from .server import (  # noqa: F401
    ControlHandler,
    SecondaryZone,
    SecondaryDnsService,
    ZONE_MANAGER,
    main,
)
