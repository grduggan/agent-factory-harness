# Operating Model: Human-AI Integrated Project Delivery (IPD)

## Core Division of Labor
Instead of treating AI as an ad-hoc autocomplete widget or delegating unsupervised production authority to autonomous loops, this harness enforces **Integrated Project Delivery (IPD)** across two distinct poles:

| Pole | Ownership | Never Does |
| :--- | :--- | :--- |
| **Human Architect** | Macro vision, domain truth, trade-off decisions, acceptance sign-off on 4 irreversible external Hard Gates | Hand-patching boilerplate or debugging mechanical syntax errors |
| **Agent Collective** | 100% of code generation, stack selection, isolated testing, security scanning, documentation, and verification proofs | Bypassing gates, weakening `audit/` checks, or executing irreversible external actions without sign-off |

## Immutable Generator vs. Evaluator Separation
Every child workspace spawned by `bin/harness.py` splits into two hard lanes:
- **Generator Lane (`src/`):** Builds production code, tests, and local previews.
- **Evaluator Lane (`audit/`):** Owns fail-closed `audit/verify.sh` gates. Any Git diff touching `audit/` triggers a mandatory tamper notice reviewed by a **fresh, zero-history headless Evaluator** that shares zero Builder conversation context.

## Zero-Token Pre-Filtering Standard
Never burn frontier LLM tokens on deterministic work. Local Python scripts handle secret scanning, schema validation, Git diff summarization, deduplication, and triage at **0 tokens**, escalating only distilled failures or macro architecture decisions to cloud reasoning models.
