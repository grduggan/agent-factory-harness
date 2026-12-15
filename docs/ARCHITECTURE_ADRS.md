# Architecture Decision Records (Summary)

| ADR | Area | Decision |
| :--- | :--- | :--- |
| **ADR-001** | Quarantine & Clean-Room Root | Isolate active control plane from read-only legacy archives with **zero symlinks**. |
| **ADR-002** | Independent Repo Topology | Nested child workspaces gitignored by root; each child is an independent Git repo. |
| **ADR-003** | Zero-Dependency Control Plane | Pure Python 3 stdlib CLI (`bin/harness.py`) for deterministic scaffolding, sync, and audits. |
| **ADR-004** | Autonomy & 4 HITL Hard Gates | Full internal autonomy; pause strictly for 4 irreversible external actions. |
| **ADR-005** | Platform Agnosticism | Plain Markdown directives (`AGENTS.md`, `STATE.md`) portable across any LLM harness. |
| **ADR-006** | Uniform Workspace Contract | Minimal 5-part anatomy (`AGENTS.md`, `FACTORY.md`, `STATE.md`, `src/`, `audit/verify.sh`). |
| **ADR-007** | 3-Tier Verification & Hardening | Managed `pre-commit` hooks, secret-content scanner, `audit/` tamper notices, and headless Evaluator audits. |
| **ADR-008** | Scoped Skills & Floor Audits | Factory-sandboxed skills (build-first ethos) + periodic Floor Audits pruning unused skills. |
| **ADR-009** | Two-Tier Distilled Memory | Git-tracked concise workspace memory logs + 1-line root index; gitignored `intake/` for raw media/PII. |
| **ADR-010** | Zero-Collision Concurrency | POSIX `fcntl.flock` mutexes, atomic `os.replace` writes, TTL checkout leases (fail-closed exit `2`). |
| **ADR-011** | Interactive Visual App QA | Mandatory multi-viewport (mobile + desktop) human-interaction browser QA gate before preview handoff. |
