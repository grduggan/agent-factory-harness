# Security Posture & Human-in-the-Loop (HITL) Policy Gates

## The 4 Irreversible External Hard Gates
Agents operate autonomously inside local workspaces (scaffolding, coding, running tests, local commits), pausing for explicit human sign-off **only** on:
1. **Financial Commitments / Filings:** Paid APIs, purchases, ads, legal/tax submissions.
2. **Public Production Deploys & Publishes:** Cutting over live production domains or pushing public Git repositories.
3. **Mutating Read-Only Archives:** Legacy reference archives remain strictly read-only.
4. **Secrets & Credential Hygiene:** Zero `.env`, API keys, tokens, or PII in tracked Git repos; secrets stay in OS Keychain or platform secret stores.

## 3-Tier Verification Ladder
- **Tier 0 (Mechanical — 0 Tokens, Every Commit):** Managed `.git/hooks/pre-commit` runs central secret-content regexes, symlink/quarantine checks, `audit/` tamper notices, and fail-closed `audit/verify.sh`. `git commit --no-verify` is prohibited.
- **Tier 1 (Independent Headless Evaluator — Every Milestone):** A fresh read-only sub-agent with zero Builder history inspects `git diff` against acceptance criteria and verifies no checks were weakened (`PASS` / `REJECT`).
- **Tier 2 (Live Retrieval Check — Stack Locks & Hard Gates):** Retrieve current official vendor docs before locking production architecture or security boundaries.
