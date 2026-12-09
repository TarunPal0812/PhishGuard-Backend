import asyncio
import json
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.agent.loop import investigate
from app.services.email_parser import parse_eml

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "data" / "samples"
EVAL_DIR = Path(__file__).resolve().parents[1] / "data" / "eval"


async def _eval_one(sem: asyncio.Semaphore, path: Path, expected_positive: bool) -> dict[str, Any]:
    async with sem:
        raw = await asyncio.to_thread(path.read_bytes)
        parsed = parse_eml(raw)
        tool_calls = 0

        async def on_step(
            kind: str,
            tool: str | None,
            inp: dict[str, Any] | None,
            out: dict[str, Any] | None,
        ) -> None:
            nonlocal tool_calls
            if kind == "tool_call":
                tool_calls += 1

        t0 = time.perf_counter()
        result = await investigate(parsed, on_step)
        latency = time.perf_counter() - t0
        predicted_positive = result.verdict in ("suspicious", "malicious")
        return {
            "file": str(path.relative_to(SAMPLES_DIR)),
            "expected_positive": expected_positive,
            "predicted_positive": predicted_positive,
            "verdict": result.verdict,
            "risk_score": result.risk_score,
            "tool_calls": tool_calls,
            "latency_s": round(latency, 2),
        }


async def main() -> None:
    """Evaluate the agent on labeled samples in data/samples/{phish,legit}."""
    sem = asyncio.Semaphore(5)
    tasks: list[asyncio.Future[dict[str, Any]]] = []
    for p in sorted((SAMPLES_DIR / "phish").glob("*.eml")):
        tasks.append(asyncio.ensure_future(_eval_one(sem, p, True)))
    for p in sorted((SAMPLES_DIR / "legit").glob("*.eml")):
        tasks.append(asyncio.ensure_future(_eval_one(sem, p, False)))

    if not tasks:
        print("No .eml samples found in data/samples/{phish,legit}")
        return

    rows = await asyncio.gather(*tasks)
    tp = sum(1 for r in rows if r["expected_positive"] and r["predicted_positive"])
    fp = sum(1 for r in rows if not r["expected_positive"] and r["predicted_positive"])
    fn = sum(1 for r in rows if r["expected_positive"] and not r["predicted_positive"])
    tn = sum(1 for r in rows if not r["expected_positive"] and not r["predicted_positive"])

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    avg_tools = sum(r["tool_calls"] for r in rows) / len(rows)
    avg_latency = sum(r["latency_s"] for r in rows) / len(rows)

    summary = {
        "timestamp": datetime.now(UTC).isoformat(),
        "total": len(rows),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "avg_tool_calls": round(avg_tools, 2),
        "avg_latency_s": round(avg_latency, 2),
        "results": rows,
    }
    EVAL_DIR.mkdir(parents=True, exist_ok=True)
    out_path = EVAL_DIR / f"{datetime.now(UTC).date().isoformat()}.json"
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "results"}, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
