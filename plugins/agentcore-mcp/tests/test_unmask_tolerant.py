# -*- coding: utf-8 -*-
"""反掩码容错回归（2026-12-16，agentcore-mcp 侧）：模型抹掉或改写占位符括号后仍能还原。

事故：占位符带书名号「车牌137」，模型回传时抹掉括号变成裸「车牌137」，
精确 token 匹配对不上，裸占位符进了工具参数（如 manage_whitelist 的 plate）。

规则（与 office_proxy 同规）：按 token 长度从长到短依次处理每个 (真实值, token)：
  1) 精确 token（带原括号）任意位置替换；
  2) 「X」与 [X] 两种括号写法互认，任意位置；
  3) 车牌类裸写法 车牌N：前后都不是 ASCII 数字时才还原；
  4) 其它类别（公司/手机/证件）裸写法：仅整串 trim 后恰好等于它时还原。

用例与 office_proxy/tests/test_unmask_tolerant.py 一一对应，另加
test_unmask_arguments_plate_restored 验证工具参数 dict 的 plate 还原为真实值。
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest


SERVER_PATH = Path(__file__).resolve().parent.parent / "mcp_server.py"


def _load_server():
    name = "agentcore_mcp_under_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, SERVER_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


mcp = _load_server()

PLATE_137 = "苏A00001"
PLATE_13 = "苏A00002"
ORG_1 = "示例甲环境科技有限公司"
ORG_12 = "示例乙再生资源有限公司"
PHONE_1 = "10000000000"

MAPPING = {
    PLATE_137: "「车牌137」",
    PLATE_13: "「车牌13」",
    ORG_1: "「公司1」",
    ORG_12: "「公司12」",
    PHONE_1: "「手机1」",
}


def _pairs(tmp_path, monkeypatch, mapping):
    path = tmp_path / "pfaix_mask_map.json"
    path.write_text(json.dumps(mapping, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setenv("AGENTCORE_MASK_FILE", str(path))
    monkeypatch.setattr(mcp, "_mask_disabled", lambda: False)
    _, pairs = mcp._load_unmask_map()
    return pairs


def test_exact_token_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("前「车牌137」后", pairs) == "前%s后" % PLATE_137


def test_bare_plate_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("车牌137进场", pairs) == PLATE_137 + "进场"


def test_bare_plate_longest_token_wins(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("车牌137", pairs) == PLATE_137
    assert mcp.unmask_text("车牌13", pairs) == PLATE_13


@pytest.mark.parametrize("text", ["1车牌1372", "车牌1372", "1车牌137"])
def test_bare_plate_adjacent_digits_not_restored(tmp_path, monkeypatch, text):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text(text, pairs) == text


def test_bare_org_followed_by_text_not_touched(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("公司12点来", pairs) == "公司12点来"


def test_bare_phone_followed_by_digits_not_touched(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("手机10000000000", pairs) == "手机10000000000"


def test_bare_org_whole_string_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("公司1", pairs) == ORG_1


def test_alt_bracket_plate_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("前[车牌137]后", pairs) == "前%s后" % PLATE_137


def test_unmask_arguments_plate_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    out = mcp._unmask_arguments({"action": "add", "plate": "车牌137"}, pairs)
    assert out == {"action": "add", "plate": PLATE_137}
