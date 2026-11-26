"""RFC 1982 32 位循环序列号比较。"""
from __future__ import annotations

import pytest

from dns_forwarder.zone_transfer import (
    SERIAL_HALF,
    Serial,
    normalize_serial,
    serial_compare,
    serial_newer,
    serial_relation,
)


@pytest.mark.parametrize(
    "candidate,current,expected",
    [
        (10, 5, "newer"),
        (5, 10, "older"),
        (7, 7, "equal"),
        # 回绕：在用接近 2^32，候选从小序号开始但只超前一小段 -> 更新
        (10, 0xFFFFFFF0, "newer"),
        (0, 0xFFFFFFFE, "newer"),
        (5, 0xFFFFFFF0, "newer"),          # 差值 21
        # 反向：候选是大序号，在用是小序号 -> 更旧
        (0xFFFFFFF0, 10, "older"),
        # 恰差半圈：RFC1982 未定义，按“不更新”处理
        ((100 + SERIAL_HALF) & 0xFFFFFFFF, 100, "undefined"),
        ((0 + SERIAL_HALF), 0, "undefined"),
        (0, SERIAL_HALF, "undefined"),
        # 超过半圈的前向差值应判为更旧
        (100 + SERIAL_HALF + 50, 100, "older"),
    ],
)
def test_serial_relation_cases(candidate, current, expected):
    assert serial_relation(candidate, current) == expected


def test_serial_newer_only_for_strictly_newer():
    assert serial_newer(11, 10) is True
    assert serial_newer(10, 10) is False
    assert serial_newer(9, 10) is False
    half = (10 + SERIAL_HALF) & 0xFFFFFFFF
    assert serial_newer(half, 10) is False


def test_serial_compare_three_state():
    assert serial_compare(11, 10) == 1
    assert serial_compare(9, 10) == -1
    assert serial_compare(10, 10) == 0
    assert serial_compare((10 + SERIAL_HALF) & 0xFFFFFFFF, 10) == 0


def test_normalize_serial_masks_to_32_bits_and_parses_text():
    assert normalize_serial("2026112601") == 2026112601
    assert normalize_serial(2**32 + 7) == 7
    assert normalize_serial("4294967297") == 1
    with pytest.raises(ValueError):
        normalize_serial("")
    with pytest.raises(ValueError):
        normalize_serial(None)


def test_serial_wrapper_operators_wrap():
    assert Serial(10) > Serial(0xFFFFFFF0)
    assert not (Serial(0xFFFFFFF0) > Serial(10))
    assert Serial(1) == Serial(1 + 2**32)
    half = Serial((100 + SERIAL_HALF) & 0xFFFFFFFF)
    assert not (half > Serial(100))
    assert not (half < Serial(100))
    assert Serial(101) >= Serial(101)
    assert Serial(99) <= Serial(100)
