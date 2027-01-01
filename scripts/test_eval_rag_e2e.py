#!/usr/bin/env python3
"""Unit tests for eval_rag_e2e (stdlib only, no network)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from dataclasses import asdict
from datetime import datetime
from io import StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_rag_e2e as runner  # noqa: E402


def hit(content: str, score: float = 0.9) -> dict:
    return {"content": content, "memory_id": "m", "rrf_score": score, "sem_cos": 0.7, "kw_bm25": 1.0}


def case(expect_title=None, expect_fragments=None, cid="T01") -> dict:
    return {
        "id": cid,
        "question": "q",
        "ns": "org/test",
        "expect_title": expect_title or ["RIGHT"],
        "expect_fragments": expect_fragments or [],
        "note": "",
    }


def rich_hit(content: str, memory_id: str = "m1", **overrides) -> dict:
    item = {
        "content": content,
        "memory_id": memory_id,
        "rrf_score": 0.031,
        "kw_bm25": 1.2,
        "sem_cos": 0.7,
        "primary_channel": "keyword",
        "channel_scores": {"keyword": 0.0164, "semantic": 0.0159, "temporal": 0.0147},
        "access_count": 3,
        "last_recalled": "2026-12-30T10:00:00Z",
        "source": "kb",
    }
    item.update(overrides)
    return item


class TitleMatchingTest(unittest.TestCase):
    def test_any_of_title(self):
        c = case(["监管程序-§7", "核查管理规定-§5.3"])
        self.assertEqual(runner.score_case(c, [hit("x 核查管理规定-§5.3.md")]).rank, 1)
        self.assertEqual(runner.score_case(c, [hit("x 监管程序-§7.md")]).rank, 1)
        self.assertIsNone(runner.score_case(c, [hit("x 监管程序-§6.md")]).rank)

    def test_first_hit_rank_and_top_score(self):
        c = case()
        results = [hit("other", 0.8), hit("other", 0.7), hit("doc RIGHT.md", 0.6)]
        r = runner.score_case(c, results, k=10)
        self.assertTrue(r.hit)
        self.assertEqual(r.rank, 3)
        self.assertEqual(r.top_score, 0.8)

    def test_k_caps_rank(self):
        c = case()
        results = [hit("other")] * 5 + [hit("doc RIGHT.md")]
        self.assertIsNone(runner.score_case(c, results, k=5).rank)
        self.assertEqual(runner.score_case(c, results, k=6).rank, 6)


class FragmentMatchingTest(unittest.TestCase):
    def test_all_fragments_in_top5_union(self):
        c = case(expect_fragments=["滴漏", "100元"])
        results = [hit("有关滴漏"), hit("罚款100元")]
        self.assertTrue(runner.score_case(c, results).fragment_hit)

    def test_missing_fragment_fails(self):
        c = case(expect_fragments=["滴漏", "100元"])
        self.assertFalse(runner.score_case(c, [hit("滴漏罚300元")]).fragment_hit)

    def test_fragment_beyond_top5_ignored(self):
        c = case(expect_fragments=["滴漏", "100元"])
        results = [hit("滴漏")] * 4 + [hit("other"), hit("100元")]
        self.assertFalse(runner.score_case(c, results).fragment_hit)

    def test_empty_fragments_trivially_hit(self):
        self.assertTrue(runner.score_case(case(), []).fragment_hit)


class MetricTest(unittest.TestCase):
    def test_hit_at_boundaries_and_mrr(self):
        cases = [case(cid=f"C{i}") for i in range(4)]
        results = [
            runner.score_case(cases[0], [hit("RIGHT")]),
            runner.score_case(cases[1], [hit("no"), hit("no"), hit("RIGHT")]),
            runner.score_case(cases[2], [hit("no")] * 4 + [hit("RIGHT")]),
            runner.score_case(cases[3], [hit("no")] * 5 + [hit("RIGHT")]),
        ]
        s = runner.summarize(results)
        self.assertAlmostEqual(s["hit@1"], 0.25)
        self.assertAlmostEqual(s["hit@3"], 0.50)
        self.assertAlmostEqual(s["hit@5"], 0.75)
        self.assertAlmostEqual(s["mrr"], (1 + 1 / 3 + 1 / 5 + 1 / 6) / 4)
        dist = s["hit_top1_scores"]
        self.assertEqual(dist["n"], 1)  # type: ignore[index]
        self.assertEqual(dist["min"], 0.9)  # type: ignore[index]
        self.assertEqual(s["miss_top1_scores"]["n"], 3)  # type: ignore[index]

    def test_baseline_delta_computation(self):
        before = {"hit@1": 0.4, "hit@3": 0.6, "hit@5": 0.7, "mrr": 0.5, "fragment@5": 0.3}
        after = {"hit@1": 0.7, "hit@3": 0.8, "hit@5": 0.8, "mrr": 0.65, "fragment@5": 0.5}
        d = runner.compute_deltas(before, after)
        self.assertAlmostEqual(d["hit@1"]["delta_pp"], 30.0)
        self.assertAlmostEqual(d["mrr"]["after"], 65.0)
        self.assertAlmostEqual(d["fragment@5"]["delta_pp"], 20.0)
        self.assertAlmostEqual(d["hit@5"]["delta_pp"], 10.0)


class KeyResolutionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        (self.home / ".svc-secrets").mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    @contextmanager
    def temp_home(self, extra_env=None):
        env = {"HOME": str(self.home), "USERPROFILE": str(self.home)}
        env.pop("MEMORIA_ADMIN_KEY", None)
        if extra_env:
            env.update(extra_env)
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            runner.Path, "home", return_value=self.home
        ):
            yield

    def write_env(self, name: str, content: str) -> None:
        (self.home / ".svc-secrets" / name).write_text(content, encoding="utf-8")

    def test_env_wins_over_files(self):
        self.write_env("agent-core.env", "MEMORIA_ADMIN_KEY=from-agent-core\n")
        self.write_env("memoria.env", "MEMORIA_ADMIN_KEY=from-memoria\n")
        with self.temp_home({"MEMORIA_ADMIN_KEY": "from-env"}):
            self.assertEqual(runner.resolve_key(), "from-env")

    def test_agent_core_env_before_memoria_env(self):
        self.write_env("agent-core.env", "# comment\nMEMORIA_ADMIN_KEY='from-agent-core'\n")
        self.write_env("memoria.env", 'MEMORIA_ADMIN_KEY="from-memoria"\n')
        with self.temp_home():
            self.assertEqual(runner.resolve_key(), "from-agent-core")

    def test_memoria_env_fallback(self):
        self.write_env("memoria.env", "MEMORIA_ADMIN_KEY=from-memoria\n")
        with self.temp_home():
            self.assertEqual(runner.resolve_key(), "from-memoria")

    def test_no_key_exits(self):
        with self.temp_home():
            with self.assertRaises(SystemExit):
                runner.resolve_key()


class TopChannelsTest(unittest.TestCase):
    def test_top_entries_serialized(self):
        r = runner.score_case(case(), [rich_hit("doc RIGHT.md\nbody")], k=3)
        top = asdict(r)["top"]
        self.assertEqual(len(top), 1)
        self.assertEqual(top[0], {
            "title": "doc RIGHT.md",
            "right": True,
            "memory_id": "m1",
            "rrf_score": 0.031,
            "kw_bm25": 1.2,
            "sem_cos": 0.7,
            "primary_channel": "keyword",
            "channel_scores": {"keyword": 0.0164, "semantic": 0.0159, "temporal": 0.0147},
            "access_count": 3,
            "last_recalled": "2026-12-30T10:00:00Z",
        })

    def test_missing_fields_become_none(self):
        r = runner.score_case(case(), [{"content": "doc RIGHT.md"}], k=3)
        top = asdict(r)["top"]
        self.assertEqual(len(top), 1)
        self.assertEqual(top[0]["title"], "doc RIGHT.md")
        for key in ("memory_id", "rrf_score", "kw_bm25", "sem_cos", "primary_channel",
                    "channel_scores", "access_count", "last_recalled"):
            self.assertIsNone(top[0][key], key)
        self.assertNotIn("source", top[0])

    def test_top_capped_by_k(self):
        results = [rich_hit(f"other {i}", memory_id=f"m{i}") for i in range(4)]
        r = runner.score_case(case(), results, k=2)
        self.assertEqual([e["memory_id"] for e in r.top], ["m0", "m1"])

    def test_channel_line_formats_old_to_new(self):
        before = {"id": "T01", "top": [
            {"title": "other", "memory_id": "x"},
            {"title": "other2", "memory_id": "y"},
            {"title": "doc RIGHT.md", "memory_id": "m1", "kw_bm25": 1.0, "sem_cos": 0.6,
             "channel_scores": {"keyword": 0.0164, "temporal": 0.0147}},
        ]}
        after = {"id": "T01", "top": [
            {"title": "doc RIGHT.md", "memory_id": "m1", "kw_bm25": 1.2, "sem_cos": 0.7,
             "channel_scores": {"keyword": 0.0200, "temporal": 0.0130}},
        ]}
        line = runner.format_baseline_channels({"cases": [before]}, {"cases": [after]}, [case()])
        self.assertEqual(len(line), 1)
        self.assertIn("gold rank 3->1", line[0])
        self.assertIn("kw_bm25 1.0000->1.2000", line[0])
        self.assertIn("sem_cos 0.6000->0.7000", line[0])
        self.assertIn("keyword 0.0164->0.0200", line[0])
        self.assertIn("temporal 0.0147->0.0130", line[0])

    def test_channel_line_uses_scoring_predicate(self):
        # A non-gold block mentions the gold title in its body and ranks first;
        # scoring sees it as the first right block, so diagnosis must agree.
        c = case()
        body_mention = rich_hit("other title\nmentions RIGHT in body", memory_id="m0",
                                kw_bm25=2.5, sem_cos=0.8,
                                channel_scores={"keyword": 0.0200, "semantic": 0.0100})
        title_gold = rich_hit("doc RIGHT.md", memory_id="m1",
                              kw_bm25=1.0, sem_cos=0.6,
                              channel_scores={"keyword": 0.0164, "temporal": 0.0147})
        scored = runner.score_case(c, [body_mention, title_gold], k=3)
        self.assertEqual(scored.rank, 1)
        self.assertTrue(scored.top[0]["right"])
        self.assertTrue(scored.top[1]["right"])
        lines = runner.format_baseline_channels(
            {"cases": [asdict(scored)]}, {"cases": [asdict(scored)]}, [c]
        )
        self.assertEqual(len(lines), 1)
        self.assertIn("gold rank 1->1", lines[0])
        self.assertIn("kw_bm25 2.5000->2.5000", lines[0])
        self.assertIn("sem_cos 0.8000->0.8000", lines[0])
        self.assertIn("keyword 0.0200->0.0200", lines[0])
        self.assertNotIn("1.0000->1.0000", lines[0])

    def test_channel_line_ignores_title_fallback_when_right_flag_present(self):
        c = case()
        scored = runner.score_case(c, [rich_hit("other", memory_id="m0")], k=3)
        self.assertFalse(scored.top[0]["right"])
        lines = runner.format_baseline_channels(
            {"cases": [asdict(scored)]}, {"cases": [asdict(scored)]}, [c]
        )
        self.assertEqual(len(lines), 1)
        self.assertIn("gold rank -->-", lines[0])


class JsonOutputTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.golden = self.root / "golden.jsonl"
        self.golden.write_text(json.dumps(case(), ensure_ascii=False) + "\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, hits, out, baseline=None, extra_args=None):
        args = ["--golden", str(self.golden), "--k", "3", "--json", str(out)]
        if baseline is not None:
            args += ["--baseline", str(baseline)]
        if extra_args:
            args += extra_args
        stdout = StringIO()
        with mock.patch.object(runner, "resolve_key", return_value="dummy"), \
                mock.patch.object(runner, "search_memoria", return_value=hits), \
                redirect_stdout(stdout):
            code = runner.main(args)
        return code, stdout.getvalue()

    def test_meta_and_top_in_json(self):
        out = self.root / "out.json"
        code, _ = self.run_main([rich_hit("doc RIGHT.md")], out, extra_args=["--ns", "org/override"])
        self.assertEqual(code, 0)
        payload = json.loads(out.read_text(encoding="utf-8"))
        meta = payload["meta"]
        self.assertEqual(meta["mcp_url"], runner.DEFAULT_MCP_URL)
        self.assertEqual(meta["k"], 3)
        self.assertEqual(meta["ns"], "org/override")
        self.assertEqual(meta["golden"], str(self.golden))
        datetime.fromisoformat(meta["run_at"])
        self.assertEqual(payload["cases"][0]["top"][0]["title"], "doc RIGHT.md")

    def test_baseline_without_top_still_compares(self):
        baseline = self.root / "old.json"
        baseline.write_text(json.dumps({
            "summary": {"hit@1": 0.0, "hit@3": 0.0, "hit@5": 0.0, "mrr": 0.0, "fragment@5": 0.0},
            "cases": [{"id": "T01", "rank": None, "top_titles": ["old"]}],
        }), encoding="utf-8")
        code, text = self.run_main([rich_hit("doc RIGHT.md")], self.root / "out.json", baseline=baseline)
        self.assertEqual(code, 0)
        self.assertIn("Baseline comparison", text)
        self.assertNotIn("gold rank", text)

    def test_baseline_with_top_prints_channel_comparison(self):
        baseline = self.root / "old.json"
        old_hit = rich_hit("other", memory_id="x", kw_bm25=1.0, sem_cos=0.6,
                           channel_scores={"keyword": 0.0164, "temporal": 0.0147})
        gold_hit = rich_hit("doc RIGHT.md", memory_id="m1", kw_bm25=1.0, sem_cos=0.6,
                            channel_scores={"keyword": 0.0164, "temporal": 0.0147})
        old_case = runner.score_case(case(), [old_hit, old_hit, gold_hit], k=3)
        baseline.write_text(json.dumps({
            "summary": {"hit@1": 0.0, "hit@3": 1.0, "hit@5": 1.0, "mrr": 1 / 3, "fragment@5": 1.0},
            "cases": [asdict(old_case)],
        }), encoding="utf-8")
        new_gold = rich_hit("doc RIGHT.md", memory_id="m1", kw_bm25=1.2, sem_cos=0.7,
                            channel_scores={"keyword": 0.0200, "temporal": 0.0130})
        code, text = self.run_main([new_gold], self.root / "out.json", baseline=baseline)
        self.assertEqual(code, 0)
        self.assertIn("gold rank 3->1", text)
        self.assertIn("kw_bm25 1.0000->1.2000", text)
        self.assertIn("sem_cos 0.6000->0.7000", text)
        self.assertIn("keyword 0.0164->0.0200", text)
        self.assertIn("temporal 0.0147->0.0130", text)


if __name__ == "__main__":
    unittest.main()
