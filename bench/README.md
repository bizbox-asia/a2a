# bench

Reproducible baseline for a2a CLI latency over HTTP and Iroh on one machine.

```bash
# Python, cross-platform
python3 bench/bench_transport.py --iterations 30 --warmup 5

# Windows PowerShell
.\bench\bench_transport.ps1 -Iterations 30 -Warmup 5
```

Outputs `samples.csv`, `summary.md`, `summary.json` in a temp directory.

## What it measures

End-to-end CLI latency for `ping` and `send --async-mode`, including process startup. It starts one mock node with both transports on `[IP_REDACTED]:9210` and alternates HTTP/Iroh samples.

## What it does not measure

- Pure network RTT (process startup dominates).
- WAN or NAT traversal conditions.
- Throughput, streaming, or long-task behavior.

A localhost result must not be used to claim that Iroh is faster than HTTP on a LAN. See [`../docs/marketing/BENCHMARK_IROH.md`](../docs/marketing/BENCHMARK_IROH.md) for the field-test protocol and claim rules.
