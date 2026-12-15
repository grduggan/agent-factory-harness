# Evolution: Why I Burned Down a 330-Skill Monolith to Build a 1,300-Line Fail-Closed Control Plane

This control plane is the **third clean-room generation** of a 2026 autonomous engineering system:

1. **Generation 1 (Monolithic Skill Vault):** Grew organically to 300+ global skills and long session chains. *Failure mode:* severe context rot, overlapping instructions, silent drift between docs and code, and high token burn.
2. **Generation 2 (Custom Daemon Orchestration):** Added background daemons, custom SQLite routers, and heavy ceremony scripts. *Failure mode:* maintenance overhead eclipsed product shipping ("tinker's paradise"), and platform lock-in prevented moving cleanly across model providers.
3. **Generation 3 (Clean-Room `agent-factory-harness`):** Deleted the daemons and global skill sprawl entirely. Replaced them with:
   - One ~1,300-line zero-dependency Python 3 control plane (`bin/harness.py`).
   - Independent nested Git repositories per domain workspace.
   - Domain-sandboxed skills (2–3 lean skills per workspace, pruned by periodic Floor Audits).
   - Two-tier distilled Markdown memory (workspace logs + root 1-line index).
   - POSIX `fcntl.flock` + TTL checkout leases enabling safe parallel multi-agent execution.

**Lesson:** Deterministic Unix primitives (Git hooks, `flock`, atomic file replacement, isolated repos) outperform sprawling agent frameworks by an order of magnitude in reliability, debuggability, and token efficiency.
