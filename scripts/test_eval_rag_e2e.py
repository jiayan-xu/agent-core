#!/usr/bin/env python3
"""Unit tests for eval_rag_e2e (stdlib only, no network)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from contextlib import contextmanager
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


if __name__ == "__main__":
    unittest.main()
