#!/usr/bin/env python3
"""Measure a2a CLI round-trip over HTTP and Iroh on one machine.

This is a baseline harness, not a pure transport microbenchmark. It starts one
mock node with both transports and measures user-visible CLI latency, including
process startup. Use it to reproduce numbers and to catch regressions. Do not
use a localhost result to claim that Iroh is faster than HTTP on a LAN.

Requires Python 3.9+ and a built a2a binary.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ENDPOINT_RE = re.compile(r"EndpointId:\s*([0-9a-fA-F]{64})")


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def default_binary(root: Path) -> Path:
    name = "a2a.exe" if os.name == "nt" else "a2a"
    for candidate in (
        root / "target" / "release" / name,
        root / "target" / "debug" / name,
    ):
        if candidate.is_file():
            return candidate
    raise SystemExit("Binary not found. Run: cargo build --release")


def wait_health(port: int, timeout: float = 25.0) -> float:
    started = time.perf_counter()
    deadline = started + timeout
    url = f"http://127.0.0.1:{port}/health"
    while time.perf_counter() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                payload = json.loads(response.read().decode("utf-8"))
            if payload.get("status") == "ok":
                return (time.perf_counter() - started) * 1000.0
        except Exception:
            time.sleep(0.2)
    raise SystemExit(f"Node did not become healthy. See the run directory logs.")


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def percentile(sorted_values: list[float], fraction: float) -> float:
    if not sorted_values:
        return 0.0
    index = min(len(sorted_values) - 1, int(len(sorted_values) * fraction))
    return sorted_values[index]


def stats(values: list[float]) -> dict:
    ordered = sorted(values)
    return {
        "n": len(ordered),
        "mean_ms": round(statistics.mean(ordered), 2),
        "p50_ms": round(percentile(ordered, 0.50), 2),
        "p95_ms": round(percentile(ordered, 0.95), 2),
        "min_ms": round(ordered[0], 2),
        "max_ms": round(ordered[-1], 2),
        "stdev_ms": round(statistics.stdev(ordered), 2) if len(ordered) > 1 else 0.0,
    }


def run_sample(binary: Path, transport: str, op: str, iteration: int, run_dir: Path) -> dict:
    cfg = str(run_dir / f"agents-{transport}.json")
    if op == "ping":
        argv = [str(binary), "ping", "--config", cfg]
    else:
        argv = [
            str(binary),
            "send",
            f"bench-{transport}",
            f"benchmark task {iteration}",
            "--async-mode",
            "--config",
            cfg,
        ]
    started = time.perf_counter()
    result = subprocess.run(
        argv, cwd=os.getcwd(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    elapsed = (time.perf_counter() - started) * 1000.0
    return {
        "transport": transport,
        "op": op,
        "iteration": iteration,
        "ms": round(elapsed, 2),
        "ok": result.returncode == 0,
        "exit_code": result.returncode,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--port", type=int, default=9210)
    parser.add_argument("--token", default="bench-token")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--out", type=Path, help="Output directory (default: temp)")
    args = parser.parse_args()

    root = repo_root()
    binary = (args.binary or default_binary(root)).resolve()
    run_dir = (args.out or Path(tempfile.mkdtemp(prefix="a2a-bench-"))).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)

    http_cfg = run_dir / "agents-http.json"
    iroh_cfg = run_dir / "agents-iroh.json"
    stderr_log = run_dir / "node.err"

    write_json(
        http_cfg,
        {
            "agents": [
                {
                    "id": "bench-http",
                    "role": "",
                    "url": f"http://127.0.0.1:{args.port}",
                    "token": args.token,
                }
            ]
        },
    )

    print("a2a benchmark")
    print(f"  binary: {binary}")
    print(f"  run:    {run_dir}")
    print(f"  n={args.iterations}, warmup={args.warmup}, port={args.port}")

    node_args = [
        str(binary),
        "serve",
        "--name",
        "bench-node",
        "--mode",
        "mock",
        "--bind",
        "127.0.0.1",
        "--port",
        str(args.port),
        "--iroh",
        "--token",
        args.token,
        "--print-token",
    ]

    with stderr_log.open("w", encoding="utf-8") as err:
        node = subprocess.Popen(
            node_args,
            cwd=run_dir,
            stdout=subprocess.DEVNULL,
            stderr=err,
        )

    try:
        health_ms = wait_health(args.port)
        log_text = stderr_log.read_text(encoding="utf-8", errors="replace")
        match = ENDPOINT_RE.search(log_text)
        if not match:
            raise SystemExit(f"Could not parse EndpointId from {stderr_log}")
        endpoint_id = match.group(1)
        print(f"  node healthy in {health_ms:.0f} ms, endpoint {endpoint_id[:12]}...")

        join_started = time.perf_counter()
        join = subprocess.run(
            [
                str(binary),
                "join",
                f"iroh://{endpoint_id}",
                "--id",
                "bench-iroh",
                "--token",
                args.token,
                "--no-verify",
                "--config",
                str(iroh_cfg),
            ],
            cwd=run_dir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        join_ms = (time.perf_counter() - join_started) * 1000.0
        if join.returncode != 0 or not iroh_cfg.exists():
            raise SystemExit("join failed")
        print(f"  join in {join_ms:.0f} ms")

        for op in ("ping", "send"):
            for i in range(args.warmup):
                run_sample(binary, "http", op, -i - 1, run_dir)
                run_sample(binary, "iroh", op, -i - 1, run_dir)

        samples: list[dict] = []
        for i in range(args.iterations):
            order = ("http", "iroh") if i % 2 == 0 else ("iroh", "http")
            for transport in order:
                for op in ("ping", "send"):
                    samples.append(run_sample(binary, transport, op, i, run_dir))

        csv_path = run_dir / "samples.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(
                handle, fieldnames=["transport", "op", "iteration", "ms", "ok", "exit_code"]
            )
            writer.writeheader()
            writer.writerows(samples)

        summary: list[dict] = []
        for op in ("ping", "send"):
            for transport in ("http", "iroh"):
                values = [
                    float(s["ms"])
                    for s in samples
                    if s["op"] == op and s["transport"] == transport and s["ok"]
                ]
                if values:
                    summary.append({"op": op, "transport": transport, **stats(values)})

        meta = {
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "iterations": args.iterations,
            "warmup": args.warmup,
            "port": args.port,
            "health_ms": round(health_ms, 2),
            "join_ms": round(join_ms, 2),
            "endpoint_id_prefix": endpoint_id[:12],
            "binary": str(binary),
            "os": platform.platform(),
            "python": platform.python_version(),
            "note": (
                "CLI end-to-end latency on one machine, including process startup. "
                "Not a pure transport microbenchmark. Do not use this to claim Iroh "
                "is faster than HTTP on a LAN."
            ),
        }
        write_json(run_dir / "summary.json", {"meta": meta, "results": summary})

        lines = [
            "# a2a transport benchmark",
            "",
            f"Generated: {meta['generated_at']}",
            "",
            f"Binary: `{binary}`",
            f"OS: {meta['os']}",
            f"Iterations: {args.iterations}, warmup: {args.warmup}, port: {args.port}",
            f"Node health: {health_ms:.0f} ms, join: {join_ms:.0f} ms",
            "",
            "| op | transport | n | mean ms | p50 ms | p95 ms | min ms | max ms | stdev |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for row in summary:
            lines.append(
                "| {op} | {transport} | {n} | {mean_ms} | {p50_ms} | {p95_ms} | "
                "{min_ms} | {max_ms} | {stdev_ms} |".format(**row)
            )
        lines += ["", f"Note: {meta['note']}", ""]
        (run_dir / "summary.md").write_text("\n".join(lines), encoding="utf-8")

        print()
        print("\n".join(lines))
        print(f"CSV:     {csv_path}")
        print(f"Summary: {run_dir / 'summary.md'}")
        print(f"JSON:    {run_dir / 'summary.json'}")
    finally:
        node.terminate()
        try:
            node.wait(timeout=5)
        except subprocess.TimeoutExpired:
            node.kill()

    return 0


if __name__ == "__main__":
    sys.exit(main())
