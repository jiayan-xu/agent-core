# -*- coding: utf-8 -*-
"""反掩码容错回归（2026-12-16，step 5 补充，agentcore-mcp 侧）：
bare=False 门控 + 排序/夹具缺口，与 office_proxy 侧一一对应。

规则（与 office_proxy 同规）：按 token 长度从长到短依次处理每个 (真实值, token)：
  1) 精确 token（带原括号）任意位置替换；
  2) 「X」与 [X] 两种括号写法互认，任意位置；
  3) 车牌类裸写法 车牌N：前后都不是 ASCII 数字时才还原（仅 bare=True）；
  4) 其它类别（公司/手机/证件）裸写法：仅整串 trim 后恰好等于它时还原（仅 bare=True）。

工具参数路径 `_unmask_arguments` 用默认 bare=True；另有
test_unmask_arguments_plate_restored 验证 plate 裸占位符还原为真实值。
"""
import importlib.util
import json
import re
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

# 夹具全部是合成值，与 office_proxy 侧一致。真实公司名、车牌、手机号不得进入本仓库。
PLATE_137 = "苏A00001"
PLATE_13 = "苏A00002"
PLATE_OLD = "苏A00003"
ORG_1 = "示例甲环境科技有限公司"
ORG_12 = "示例乙再生资源有限公司"
PHONE_1 = "10000000000"
IDCARD_1 = "000000199001010000"

MAPPING = {
    PLATE_137: "「车牌137」",
    PLATE_13: "「车牌13」",
    PLATE_OLD: "[车牌99]",
    ORG_1: "「公司1」",
    ORG_12: "「公司12」",
    PHONE_1: "「手机1」",
    IDCARD_1: "「证件1」",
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
    # 短 token 在前、长 token 在后。长 token 故意以非数字结尾（数字前缀会被
    # 车牌裸写法的 ASCII 数字边界挡住），去掉按 token 长度降序处理时短 token
    # 会先还原长 token 的前缀，得到另一辆车，用例据此失败。
    mapping = {
        PLATE_13: "「车牌13」",
        PLATE_137: "「车牌13甲」",
    }
    pairs = _pairs(tmp_path, monkeypatch, mapping)
    assert mcp.unmask_text("车牌13甲", pairs) == PLATE_137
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
    text = "手机" + PHONE_1
    assert mcp.unmask_text(text, pairs) == text


def test_bare_org_whole_string_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("公司1", pairs) == ORG_1


def test_bare_org_whitespace_trimmed_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("  公司12\n", pairs) == "  " + ORG_12 + "\n"


def test_bare_phone_whole_string_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("手机1", pairs) == PHONE_1


def test_bare_idcard_whole_string_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("证件1", pairs) == IDCARD_1


def test_alt_bracket_plate_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("前[车牌137]后", pairs) == "前%s后" % PLATE_137


def test_old_format_square_token_alt_bracket_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("前「车牌99」后", pairs) == "前%s后" % PLATE_OLD
    assert mcp.unmask_text("前[车牌99]后", pairs) == "前%s后" % PLATE_OLD


def test_bare_plate_multiple_occurrences_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("车牌13、车牌137", pairs) == PLATE_13 + "、" + PLATE_137


def test_bare_false_bare_plate_untouched(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("车牌13", pairs, bare=False) == "车牌13"


def test_bare_false_bare_org_untouched(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("公司1", pairs, bare=False) == "公司1"


def test_bare_false_closed_alt_bracket_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("[车牌137]", pairs, bare=False) == PLATE_137


def test_bare_false_unclosed_bracket_untouched(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    assert mcp.unmask_text("[车牌13", pairs, bare=False) == "[车牌13"


def test_unmask_arguments_plate_restored(tmp_path, monkeypatch):
    pairs = _pairs(tmp_path, monkeypatch, MAPPING)
    out = mcp._unmask_arguments({"action": "add", "plate": "车牌137"}, pairs)
    assert out == {"action": "add", "plate": PLATE_137}

# 晋/琼/蒙三个此前缺失的省份简称（车牌均为合成值）
PROVINCE_CHARS = "京津沪渝冀豫云辽黑吉苏浙皖闽赣鲁湘鄂粤桂川贵藏陕甘青宁新晋琼蒙"
NEW_PROVINCE_PLATES = ["晋A00001", "琼B00002", "蒙C00003"]


def test_plate_regex_province_class_exact_31():
    m = re.match(r"\[([^\]]+)\]", mcp._PLATE_RE.pattern)
    assert m is not None
    assert m.group(1) == PROVINCE_CHARS


@pytest.mark.parametrize("plate", NEW_PROVINCE_PLATES)
def test_new_province_plates_masked_and_unmasked(tmp_path, monkeypatch, plate):
    _pairs(tmp_path, monkeypatch, {})
    masked = mcp.mask_text("车牌" + plate + "进场")
    assert plate not in masked
    assert "「车牌1」" in masked
    _, pairs = mcp._load_unmask_map()
    assert mcp.unmask_text(masked, pairs) == "车牌" + plate + "进场"
    assert mcp.unmask_text("车牌1", pairs) == plate
