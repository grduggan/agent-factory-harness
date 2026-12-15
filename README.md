# agent-factory-harness

**Zero-dependency Python 3 multi-agent control plane with isolated Generator–Evaluator verification, fail-closed Git hooks, POSIX concurrency locks, and deterministic evaluation loops.**

> Built by [Greg Duggan](https://github.com/grduggan) (Terrapin Moon Studio) — distilled from three 2026 production iterations of autonomous multi-agent software engineering.

---

## Why Zero-Framework?

Most multi-agent frameworks collapse in real production under four failure modes:
1. **Context Rot:** Monolithic global prompt libraries and 300+ tool schemas drown reasoning quality.
2. **Self-Grading Bias (Goodhart's Law):** The same agent that writes code weakens or edits its own tests to claim victory.
3. **Secret & Blast-Radius Leakage:** Unchecked agent commits leak credentials or execute irreversible external actions.
4. **Multi-Agent State Collisions:** Parallel agent sessions corrupt shared registries and memory files.

`agent-factory-harness` solves all four using **pure Python 3 stdlib** (`fcntl.flock`, atomic `os.replace`, subprocess Git hooks, deterministic regex/contract scanners) — zero vendor lock-in, works with any coding agent harness (Claude, Gemini, OpenAI, local LLMs).

---

## Architecture

```mermaid
flowchart LR
    H["Human Architect (Intent + 4 HITL Hard Gates)"] --> C["Control Plane (bin/harness.py)"]
    C -->|"POSIX flock + TTL Lease"| W1["Isolated Workspace A (src/ + audit/)"]
    C -->|"POSIX flock + TTL Lease"| W2["Isolated Workspace B (src/ + audit/)"]
    W1 -->|"Tier 0: Pre-Commit + Secret Scan"| G["Fail-Closed Gate"]
    G -->|"Tier 1: Zero-History Evaluator"| E["Independent Auditor"]
    E -->|"PASS + Sync"| M["Two-Tier Distilled Memory Index"]
```

---

## 30-Second Quickstart & Verification

Requires **Python 3.10+** and `git`. Zero third-party packages.

```bash
# Run the full 14-test verification suite (incl. 4-process concurrent spawn & lease contention)
python3 -m unittest discover -s tests -v

# Run the standalone 4-rubric deterministic evaluation loop example
python3 examples/deterministic-eval-loop/eval_loop.py --help
```

---

## Repository Map

- `bin/harness.py` — Zero-dependency meta-control-plane CLI (`spawn`, `lock`, `audit`, `harden`, `sync`, `roster`, `memory`, `doctor`, `status`).
- `tests/test_harness_cli.py` — 14 automated tests including 4-process parallel `spawn` stress tests, fail-closed lease contention, secret blocking, and `audit/` tamper notices.
- `examples/deterministic-eval-loop/eval_loop.py` — Pure-stdlib 4-rubric deterministic convergence scorer showing how to gate LLM outputs with repeatable quantitative criteria.
- `docs/OPERATING_MODEL.md` — **Human-AI Integrated Project Delivery (IPD)**: clean division of labor between Human Architect and autonomous agent collectives.
- `docs/EVOLUTION.md` — *"Why I Burned Down a 330-Skill Agent Monolith to Build a 1,300-Line Fail-Closed Control Plane."*
- `docs/ARCHITECTURE_ADRS.md` — Sanitized Architecture Decision Records (`ADR-001` through `ADR-011`).
- `docs/SECURITY_AND_GATES.md` — The 4 Irreversible HITL Hard Gates, 3-Tier Verification Ladder, and Anti-Goodhart controls.
