#!/usr/bin/env python3
"""Retrieval benchmark for the 制度 knowledge base against a live memoria MCP.

Stdlib only. Metrics are informational (never a CI gate): exit 2 means a request
failed, otherwise exit 0.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

DEFAULT_MCP_URL = "http://127.0.0.1:9003/mcp"
DEFAULT_GOLDEN = "eval/rag_golden.jsonl"
ENV_FILES = (".svc-secrets/agent-core.env", ".svc-secrets/memoria.env")
METRIC_KEYS = ("hit@1", "hit@3", "hit@5", "mrr", "fragment@5")


@dataclass
class CaseResult:
    id: str
    question: str
    hit: bool
    rank: int | None  # 1-based rank of the first right block, None if missed
    top_score: float | None  # rrf_score of the top-1 result
    fragment_hit: bool
    elapsed: float
    top_titles: list[str] = field(default_factory=list)


def first_line(content: str) -> str:
    return content.splitlines()[0].strip() if content else ""


def is_right_block(content: str, expect_title: Sequence[str]) -> bool:
    return any(title in content for title in expect_title)


def score_case(
    case: Mapping[str, object],
    results: Sequence[Mapping[str, object]],
    k: int = 10,
    *,
    elapsed: float = 0.0,
    top_titles: Sequence[str] | None = None,
) -> CaseResult:
    """Pure scoring of one case; no network or filesystem access."""
    top = list(results[:k])
    titles = (
        list(top_titles)
        if top_titles is not None
        else [first_line(str(r.get("content", ""))) for r in top[:3]]
    )
    expect_title = list(case["expect_title"])  # type: ignore[arg-type]
    rank = next(
        (i for i, r in enumerate(top, 1) if is_right_block(str(r.get("content", "")), expect_title)),
        None,
    )
    first = top[0] if top else {}
    raw_score = first.get("rrf_score")
    top_score = float(raw_score) if raw_score is not None else None
    # Evidence recall: all fragments must appear somewhere in the top-5 contents.
    corpus = "\n".join(str(r.get("content", "")) for r in top[:5])
    fragment_hit = all(frag in corpus for frag in case.get("expect_fragments", []))  # type: ignore[union-attr]
    return CaseResult(
        id=str(case["id"]),
        question=str(case["question"]),
        hit=rank is not None,
        rank=rank,
        top_score=top_score,
        fragment_hit=fragment_hit,
        elapsed=elapsed,
        top_titles=titles,
    )


def score_distribution(values: Sequence[float]) -> dict[str, float | int] | None:
    if not values:
        return None
    return {
        "n": len(values),
        "min": min(values),
        "median": statistics.median(values),
        "max": max(values),
    }


def summarize(case_results: Sequence[CaseResult]) -> dict[str, object]:
    n = len(case_results)
    rate = lambda pred: (sum(1 for c in case_results if pred(c)) / n) if n else 0.0
    hit_scores = [c.top_score for c in case_results if c.rank == 1 and c.top_score is not None]
    miss_scores = [c.top_score for c in case_results if c.rank != 1 and c.top_score is not None]
    return {
        "cases": n,
        "hit@1": rate(lambda c: c.rank == 1),
        "hit@3": rate(lambda c: c.rank is not None and c.rank <= 3),
        "hit@5": rate(lambda c: c.rank is not None and c.rank <= 5),
        "mrr": (sum(1 / c.rank for c in case_results if c.rank) / n) if n else 0.0,
        "fragment@5": rate(lambda c: c.fragment_hit),
        "hit_top1_scores": score_distribution(hit_scores),
        "miss_top1_scores": score_distribution(miss_scores),
    }


def compute_deltas(before: Mapping[str, object], after: Mapping[str, object]) -> dict[str, dict[str, float]]:
    """Before/after metric deltas in percentage points."""
    deltas = {}
    for key in METRIC_KEYS:
        prev = float(before.get(key, 0.0))
        curr = float(after.get(key, 0.0))
        deltas[key] = {"before": prev * 100, "after": curr * 100, "delta_pp": (curr - prev) * 100}
    return deltas


def parse_env_key(text: str) -> str | None:
    for line in text.splitlines():
        if line.startswith("MEMORIA_ADMIN_KEY="):
            value = line.split("=", 1)[1].strip().strip('"').strip("'")
            if value:
                return value
    return None


def resolve_key(env: Mapping[str, str] | None = None, home: Path | None = None) -> str:
    """Resolve MEMORIA_ADMIN_KEY: env first, then agent-core.env, then memoria.env."""
    environ = os.environ if env is None else env
    value = (environ.get("MEMORIA_ADMIN_KEY") or "").strip()
    if value:
        return value
    base = Path.home() if home is None else Path(home)
    for rel in ENV_FILES:
        path = base / rel
        if path.is_file():
            value = parse_env_key(path.read_text(encoding="utf-8-sig"))
            if value:
                return value
    raise SystemExit("MEMORIA_ADMIN_KEY not found in env or ~/.svc-secrets/*.env")


def search_memoria(
    url: str,
    key: str,
    query: str,
    ns: str,
    k: int,
    timeout: float,
    req_id: int,
) -> list[dict]:
    body = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": "memory_search_v2",
            "arguments": {"query": query, "namespace": ns, "max_results": k},
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Agent-Id": "admin", "X-Agent-Key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        raise RuntimeError(f"request failed: {type(exc).__name__}: {exc}") from None
    try:
        envelope = json.loads(raw)
        text = envelope["result"]["content"][0]["text"]
        results = json.loads(text).get("results", [])
        if not isinstance(results, list):
            raise ValueError("results must be a list")
        return results[:k]
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise RuntimeError(f"invalid MCP response: {exc}") from None


def load_golden(path: Path) -> list[dict]:
    cases = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        cases.append(json.loads(line))
    return cases


def print_dist(label: str, dist: dict[str, float | int] | None) -> None:
    if dist is None:
        print(f"  {label}: n=0")
        return
    print(
        f"  {label}: n={dist['n']} min={dist['min']:.4f} "
        f"median={float(dist['median']):.4f} max={dist['max']:.4f}"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RAG retrieval benchmark against memoria MCP")
    parser.add_argument("--golden", default=DEFAULT_GOLDEN)
    parser.add_argument("--ns", help="override every case's namespace")
    parser.add_argument("--k", type=int, default=10)
    parser.add_argument("--json", dest="json_out", help="write results JSON to this path")
    parser.add_argument("--baseline", help="previous results JSON to compare against")
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    # Windows consoles default to GBK; ✓/✗ and Chinese titles must not crash the run.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    key = resolve_key()
    if args.verbose:
        print(f"key sha256[:8]={hashlib.sha256(key.encode('utf-8')).hexdigest()[:8]}")
    cases = load_golden(Path(args.golden))
    url = os.environ.get("MEMORIA_URL", DEFAULT_MCP_URL)

    results: list[CaseResult] = []
    failed = False
    for idx, case in enumerate(cases, 1):
        ns = args.ns or str(case["ns"])
        started = time.monotonic()
        try:
            hits = search_memoria(url, key, str(case["question"]), ns, args.k, args.timeout, idx)
        except RuntimeError as exc:
            failed = True
            print(f"  ERROR {case['id']}: {exc}", file=sys.stderr)
            continue
        elapsed = time.monotonic() - started
        result = score_case(case, hits, args.k, elapsed=elapsed)
        results.append(result)
        mark = "✓" if result.hit else "✗"
        rank = str(result.rank) if result.rank is not None else "-"
        score = f"{result.top_score:.4f}" if result.top_score is not None else "-"
        print(f"{result.id:4s} {mark:2s} rank={rank:>3s} top={score:>8s} {elapsed:6.2f}s")
        if args.verbose or not result.hit:
            for title in result.top_titles:
                print(f"       {title[:100]}")

    summary = summarize(results)
    print("\n=== Summary ===")
    print(f"cases={summary['cases']}  hit@1={summary['hit@1']*100:.1f}%  "
          f"hit@3={summary['hit@3']*100:.1f}%  hit@5={summary['hit@5']*100:.1f}%  "
          f"MRR={summary['mrr']:.4f}  fragment@5={summary['fragment@5']*100:.1f}%")
    print_dist("hit top-1 rrf_score", summary["hit_top1_scores"])  # type: ignore[arg-type]
    print_dist("miss top-1 rrf_score", summary["miss_top1_scores"])  # type: ignore[arg-type]

    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps({"summary": summary, "cases": [asdict(r) for r in results]}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    if args.baseline:
        baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        prev_summary = baseline.get("summary", baseline)
        deltas = compute_deltas(prev_summary, summary)
        print("\n=== Baseline comparison (percentage points) ===")
        print(f"{'metric':12s} {'before':>8s} {'after':>8s} {'delta':>8s}")
        for key_name, d in deltas.items():
            print(f"{key_name:12s} {d['before']:7.1f}% {d['after']:7.1f}% {d['delta_pp']:+7.1f}pp")

    return 2 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
