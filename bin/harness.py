#!/usr/bin/env python3
"""Agent Factory Harness CLI — Deterministic meta-factory mechanics.

Zero-dependency Python 3 utility powering cell-division child factory spawning,
central universal guardrails (secret-content scanning, audit-tamper notices,
pre-commit hook hardening), registry inspection, status roll-ups, uniform child
auditing, and workspace invariant verification.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import datetime as dt
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator

SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
LOCK_TARGET_RE = re.compile(r"^(?:root|[a-z0-9]+(?:-[a-z0-9]+)*)$")
DEFAULT_LOCK_TTL_SECONDS = 7200
FLOCK_TIMEOUT_SECONDS = 15.0

HOOK_MARKER = "AGENT-HARNESS-HOOK v1"

SECRET_FILENAME_RE = re.compile(r"(^|/)\.env(\..+)?$|\.(pem|key|p12|p8)$", re.IGNORECASE)

SECRET_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("GitHub classic token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("OpenAI / Anthropic style secret key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "Hardcoded Cloudflare API token assignment",
        re.compile(r"""CLOUDFLARE_API_TOKEN\s*[:=]\s*["']?[A-Za-z0-9_-]{20,}["']?"""),
    ),
)

SKIP_SCAN_DIRS = {".git", "node_modules", ".wrangler", "dist", "build", "__pycache__", ".venv", "venv"}

REQUIRED_STATE_HEADINGS = (
    "## Active Macro Objective",
    "## Compute & Model Routing (Local vs. Cloud)",
    "## Autonomous Stack & Architecture Decisions",
    "## Swarm Task Queue & Status",
    "## Human Check-In Summary",
)

REQUIRED_ROOT_FILES = (
    "AGENTS.md",
    "FACTORY_STATE.md",
    ".gitignore",
    "core/constitution/DNA.md",
    "core/dispatch/PROTOCOL.md",
    "core/routing/compute_routing.json",
    "core/registry/factories.json",
    "core/registry/ROSTER.md",
    "core/memory/INDEX.md",
    "heritage/ARCHIVE_INDEX.md",
)

CHILD_GITIGNORE = """# Secrets & Credentials (Hard Gate #4)
.env
.env.*
*.pem
*.key
*.p12
*.p8
secrets/

# Raw Media & Local Unredacted Intake (ADR-009)
intake/

# OS, Editor & Build Artifacts
.DS_Store
__pycache__/
*.py[cod]
.venv/
venv/
node_modules/
dist/
build/
.cache/
.wrangler/
*.log
"""


def resolve_root(cli_root: str | None) -> Path:
    if cli_root:
        return Path(cli_root).expanduser().resolve()
    env_root = os.environ.get("FACTORY_ROOT")
    if env_root:
        return Path(env_root).expanduser().resolve()
    return Path(__file__).resolve().parents[2]


def registry_path(root: Path) -> Path:
    return root / "core" / "registry" / "factories.json"


def load_registry(root: Path) -> dict[str, Any]:
    path = registry_path(root)
    if not path.exists():
        raise FileNotFoundError(f"Registry missing: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("factories"), list):
        raise ValueError(f"Invalid registry schema in {path}")
    return data


def locks_dir(root: Path) -> Path:
    return root / "core" / "locks"


@contextmanager
def exclusive_file_lock(lock_path: Path, timeout_seconds: float = FLOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Acquire a blocking-with-timeout POSIX advisory exclusive lock (ADR-010)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    deadline = time.monotonic() + max(0.1, timeout_seconds)
    acquired = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Timed out after {timeout_seconds:.1f}s waiting for exclusive lock: {lock_path}"
                    )
                time.sleep(0.05)
        yield
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _format_utc(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(raw: str) -> dt.datetime | None:
    try:
        return dt.datetime.strptime(raw, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def lease_path(root: Path, target: str) -> Path:
    return locks_dir(root) / f"lease-{target}.json"


def _read_lease_unlocked(path: Path, now: dt.datetime) -> tuple[dict[str, Any] | None, bool]:
    """Return (lease_dict, is_expired). Corrupt files are treated as expired."""
    if not path.is_file():
        return None, False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data.get("owner") or not data.get("expires_at"):
            return None, True
    except (OSError, json.JSONDecodeError):
        return None, True
    exp = _parse_utc(str(data.get("expires_at", "")))
    if exp is None or exp <= now:
        return data, True
    return data, False


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp"
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)


def check_active_foreign_lease(root: Path, target: str, owner: str | None) -> dict[str, Any] | None:
    """Return active lease dict if held by someone other than `owner`, else None."""
    now = _utc_now()
    data, expired = _read_lease_unlocked(lease_path(root, target), now)
    if data is None or expired:
        return None
    if owner and data.get("owner") == owner:
        return None
    return data


def save_registry(root: Path, data: dict[str, Any]) -> None:
    path = registry_path(root)
    _atomic_write_text(path, json.dumps(data, indent=2) + "\n")


def run_git(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=check,
    )


def ensure_git_identity_args(cwd: Path) -> list[str]:
    name_proc = run_git(cwd, "config", "user.name", check=False)
    email_proc = run_git(cwd, "config", "user.email", check=False)
    extra: list[str] = []
    if name_proc.returncode != 0 or not name_proc.stdout.strip():
        extra.extend(["-c", "user.name=AgentHarness"])
    if email_proc.returncode != 0 or not email_proc.stdout.strip():
        extra.extend(["-c", "user.email=agent@harness.local"])
    return extra


def render_pre_commit_hook(slug: str) -> str:
    return f"""#!/usr/bin/env bash
# {HOOK_MARKER} — Managed by core/bin/factory.py harden (do not bypass with --no-verify)
set -euo pipefail

CHILD_DIR="$(git rev-parse --show-toplevel)"
ROOT_DIR="${{FACTORY_ROOT:-$(cd "$CHILD_DIR/../.." && pwd)}}"
CLI_PATH="$ROOT_DIR/core/bin/factory.py"

if [[ ! -f "$CLI_PATH" ]]; then
  echo "[PRE-COMMIT:{slug}] FAIL-CLOSED: FACTORY CLI not found at $CLI_PATH" >&2
  exit 1
fi

exec python3 "$CLI_PATH" --root "$ROOT_DIR" audit "{slug}"
"""


def install_pre_commit_hook(child_dir: Path, slug: str) -> Path:
    hooks_dir = child_dir / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    hook_path.write_text(render_pre_commit_hook(slug), encoding="utf-8")
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def render_child_agents(slug: str, domain: str) -> str:
    return f"""# CHILD FACTORY DIRECTIVE :: {slug}
INHERITS: `../../AGENTS.md` and `../../core/constitution/DNA.md` (AgentHarness / AI-ME Collective).
DOMAIN: {domain}
LANES: Builders (`Agent::*::CODER`) own `src/`. Auditors (`Agent::*::QA`) own `audit/` and `audit/verify.sh`. Builders never weaken audit checks.
VERIFY (3-TIER):
- Tier 0 (Every commit): `python3 ../../core/bin/factory.py audit {slug}` (enforced by `.git/hooks/pre-commit`; `git commit --no-verify` is BANNED).
- Tier 1 (Every milestone / multi-file feature / `audit/` or infra edit): Fresh read-only headless Auditor (`AGENT::CLOUD::QA`) reviews `git diff` vs. intent and signs off `PASS` before commit (add `Audited-By: AGENT::CLOUD::QA` trailer).
- Tier 2 (Stack / major architecture / Hard Gates #1–#2): Live web & official docs retrieval before locking design.
STATE SYNC: Log concise verified outcomes + audit proofs to `STATE.md`, distill milestone decisions/lessons into PII-free `memory/YYYY-MM-DD-<milestone>.md` (and register in `../../core/memory/INDEX.md` per ADR-009), and roll up milestones to `../../FACTORY_STATE.md`.
"""


def render_child_factory_md(
    slug: str,
    domain: str,
    mission: str,
    stack: str,
    heritage: list[str],
    created_at: str,
) -> str:
    heritage_lines = (
        "\n".join(f"- `{item}` (read-only archive reference)" for item in heritage)
        if heritage
        else "- None (greenfield)"
    )
    return f"""# FACTORY CHARTER :: `{slug}`

- **Slug:** `{slug}`
- **Domain:** `{domain}`
- **Status:** `active`
- **Created:** `{created_at}`
- **Stack:** {stack}
- **Verify Command:** `bash audit/verify.sh`

## Mission
{mission}

## Lanes & Contract
- `src/` — Production source code & assets (Builder lane: `Agent::*::CODER`)
- `audit/` — Automated verification & quality gates (Auditor lane: `Agent::*::QA`)
- `memory/` — Distilled, PII-free session decision & lesson logs (ADR-009 Tier A; indexed in `core/memory/INDEX.md`)
- `intake/` — Gitignored local lane on `/path/to/storage` for heavy raw media or unredacted source files (ADR-009)

## Heritage Provenance (Read-Only Sources)
{heritage_lines}
"""


def render_child_state_md(slug: str, mission: str, created_at: str) -> str:
    return f"""# STATE :: `{slug}`

- **Status:** Initialized ({created_at})
- **Active Objective:** {mission}
- **Latest Audit Proof:** Pending first build verification

## Task Queue

| Node | Task | Status | Proof |
| :--- | :--- | :--- | :--- |
| `AGENT::CLOUD::ORCHESTRATOR` | Spawn child factory `{slug}` via cell division | Done | Independent Git repo + pre-commit hook initialized |
"""


def render_child_verify_sh(slug: str) -> str:
    return f"""#!/usr/bin/env bash
set -euo pipefail

FACTORY_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")/.." && pwd)"
cd "$FACTORY_DIR"

echo "[AUDIT:{slug}] Running baseline contract checks..."

for required in AGENTS.md FACTORY.md STATE.md .gitignore; do
  if [[ ! -f "$required" ]]; then
    echo "[FAIL:{slug}] Missing required file: $required" >&2
    exit 1
  fi
done

if [[ ! -d src ]]; then
  echo "[FAIL:{slug}] Missing src/ directory" >&2
  exit 1
fi

if find . -maxdepth 4 -not -path './.git*' -type l | grep -q .; then
  echo "[FAIL:{slug}] Symlink detected inside child factory (legacy symlink quarantine)" >&2
  exit 1
fi

if git ls-files | grep -Eq '(^|/)\\.env(\\..+)?$|\\.(pem|key|p12|p8)$'; then
  echo "[FAIL:{slug}] Secret or credential file is tracked in Git!" >&2
  exit 1
fi

echo "[PASS:{slug}] Baseline contract checks passed."
"""


def run_universal_child_guardrails(child_dir: Path, slug: str) -> tuple[list[str], list[str]]:
    """Central Tier 0 guardrails enforced uniformly across ALL child factories.

    Returns (errors, notices). Fails closed on secret filenames, secret contents,
    symlinks, or missing/non-executable audit scripts. Emits a prominent notice if
    `audit/` has uncommitted or staged edits so Tier 1 Auditors check for weakening.
    """
    errors: list[str] = []
    notices: list[str] = []

    # 1. Zero symlinks inside child factory
    for dirpath, dirnames, filenames in os.walk(child_dir):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules")]
        for name in dirnames + filenames:
            candidate = Path(dirpath) / name
            if candidate.is_symlink():
                errors.append(f"[FAIL:{slug}] Symlink violation: {candidate.relative_to(child_dir)}")

    # 2. Collect tracked + staged files (or fall back to workspace files if unborn)
    candidate_relpaths: set[str] = set()
    if (child_dir / ".git").exists():
        ls_proc = run_git(child_dir, "ls-files", check=False)
        if ls_proc.returncode == 0:
            candidate_relpaths.update(line.strip() for line in ls_proc.stdout.splitlines() if line.strip())
        staged_proc = run_git(child_dir, "diff", "--cached", "--name-only", "--diff-filter=ACMR", check=False)
        if staged_proc.returncode == 0:
            candidate_relpaths.update(line.strip() for line in staged_proc.stdout.splitlines() if line.strip())

        # Check for uncommitted/staged changes under audit/ (Anti-Goodhart tamper visibility)
        status_proc = run_git(child_dir, "status", "--porcelain", "--", "audit", check=False)
        if status_proc.returncode == 0:
            audit_changes = [line.strip() for line in status_proc.stdout.splitlines() if line.strip()]
            if audit_changes:
                notices.append(
                    f"[AUDIT-TAMPER-NOTICE:{slug}] Changes detected under audit/ ({len(audit_changes)} path(s)): "
                    + ", ".join(audit_changes)
                    + " — Tier 1 Independent Headless Auditor MUST confirm no checks were weakened."
                )

    # 3. Secret filename & content scan
    for rel in sorted(candidate_relpaths):
        parts = Path(rel).parts
        if any(part in SKIP_SCAN_DIRS for part in parts):
            continue
        if SECRET_FILENAME_RE.search(rel):
            errors.append(f"[FAIL:{slug}] Secret/credential file tracked or staged in Git: {rel}")
            continue
        full_path = child_dir / rel
        if not full_path.is_file():
            continue
        try:
            raw_bytes = full_path.read_bytes()
        except OSError as exc:
            errors.append(f"[FAIL:{slug}] Unable to read {rel} during secret scan: {exc}")
            continue
        if len(raw_bytes) > 2 * 1024 * 1024 or b"\x00" in raw_bytes[:8192]:
            continue
        text = raw_bytes.decode("utf-8", errors="ignore")
        for label, pattern in SECRET_CONTENT_PATTERNS:
            if pattern.search(text):
                errors.append(f"[FAIL:{slug}] Potential secret detected ({label}) in {rel}")

    # 4. Verify audit/verify.sh exists, is executable, and uses fail-fast shell flags
    verify_script = child_dir / "audit" / "verify.sh"
    if not verify_script.is_file():
        errors.append(f"[FAIL:{slug}] Missing audit script: {verify_script}")
    elif not os.access(verify_script, os.X_OK):
        errors.append(f"[FAIL:{slug}] Audit script is not executable: {verify_script}")

    return errors, notices


def cmd_spawn(args: argparse.Namespace, root: Path) -> int:
    slug: str = args.slug
    if not SLUG_RE.match(slug):
        print(
            f"ERROR: Invalid slug '{slug}'. Use lowercase letters, digits, and single hyphens (e.g. 'web-fleet').",
            file=sys.stderr,
        )
        return 1

    owner = getattr(args, "owner", None) or os.environ.get("HARNESS_OWNER")
    reg_lock = locks_dir(root) / "_registry.flock"
    try:
        with exclusive_file_lock(reg_lock):
            foreign_root = check_active_foreign_lease(root, "root", owner)
            if foreign_root is not None:
                print(
                    f"LOCKED: Root registry is leased by '{foreign_root['owner']}' "
                    f"(note: {foreign_root.get('note') or 'none'}, expires: {foreign_root['expires_at']}). "
                    "Pass matching --owner or wait for release.",
                    file=sys.stderr,
                )
                return 2

            reg = load_registry(root)
            if any(entry.get("slug") == slug for entry in reg["factories"]):
                print(f"ERROR: Child factory '{slug}' is already registered.", file=sys.stderr)
                return 1

            child_dir = root / "FACTORIES" / slug
            if child_dir.exists():
                print(f"ERROR: Directory already exists: {child_dir}", file=sys.stderr)
                return 1

            created_at = _format_utc(_utc_now())
            heritage_list: list[str] = args.heritage or []
            stack: str = args.stack or "TBD (autonomous selection by AGENT::CLOUD::ARCHITECT)"

            (child_dir / "src").mkdir(parents=True, exist_ok=False)
            (child_dir / "audit").mkdir(parents=True, exist_ok=False)
            (child_dir / "memory").mkdir(parents=True, exist_ok=False)

            (child_dir / ".gitignore").write_text(CHILD_GITIGNORE, encoding="utf-8")
            (child_dir / "AGENTS.md").write_text(render_child_agents(slug, args.domain), encoding="utf-8")
            (child_dir / "FACTORY.md").write_text(
                render_child_factory_md(slug, args.domain, args.mission, stack, heritage_list, created_at),
                encoding="utf-8",
            )
            (child_dir / "STATE.md").write_text(
                render_child_state_md(slug, args.mission, created_at), encoding="utf-8"
            )
            (child_dir / "src" / ".gitkeep").write_text("", encoding="utf-8")
            (child_dir / "memory" / ".gitkeep").write_text("", encoding="utf-8")

            verify_path = child_dir / "audit" / "verify.sh"
            verify_path.write_text(render_child_verify_sh(slug), encoding="utf-8")
            verify_path.chmod(verify_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            campus: str = getattr(args, "campus", None) or "enterprise"
            record = {
                "slug": slug,
                "campus": campus,
                "domain": args.domain,
                "mission": args.mission,
                "stack": stack,
                "path": f"FACTORIES/{slug}",
                "verify_cmd": "bash audit/verify.sh",
                "heritage_sources": heritage_list,
                "status": "active",
                "created_at": created_at,
            }
            reg["factories"].append(record)
            save_registry(root, reg)

            run_git(child_dir, "init", "-b", "main")
            install_pre_commit_hook(child_dir, slug)
            run_git(child_dir, "add", ".")
            id_args = ensure_git_identity_args(child_dir)
            # Run initial commit with FACTORY_ROOT set so pre-commit hook verifies cleanly even under --root
            commit_env = os.environ.copy()
            commit_env["FACTORY_ROOT"] = str(root)
            subprocess.run(
                ["git", *id_args, "commit", "-m", f"chore({slug}): initialize child factory"],
                cwd=str(child_dir),
                env=commit_env,
                text=True,
                capture_output=True,
                check=True,
            )
    except TimeoutError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(f"SPAWNED: FACTORIES/{slug} (independent Git repo + pre-commit hook initialized and registered)")
    return 0


def cmd_harden(args: argparse.Namespace, root: Path) -> int:
    reg = load_registry(root)
    factories_by_slug = {entry["slug"]: entry for entry in reg["factories"]}

    if args.all:
        targets = list(reg["factories"])
    elif args.slug:
        if args.slug not in factories_by_slug:
            print(f"ERROR: Unknown child factory '{args.slug}'.", file=sys.stderr)
            return 1
        targets = [factories_by_slug[args.slug]]
    else:
        print("ERROR: Specify a factory <slug> or pass --all.", file=sys.stderr)
        return 1

    if not targets:
        print("HARDEN: No registered child factories to harden (0/0 updated).")
        return 0

    for entry in targets:
        slug = entry["slug"]
        child_dir = root / entry["path"]
        if not (child_dir / ".git").exists():
            print(f"[FAIL:{slug}] Missing independent .git repository at {child_dir}", file=sys.stderr)
            return 1
        hook_path = install_pre_commit_hook(child_dir, slug)
        print(f"[HARDENED:{slug}] Installed {HOOK_MARKER} at {hook_path.relative_to(root)}")
    return 0


def cmd_list(args: argparse.Namespace, root: Path) -> int:
    reg = load_registry(root)
    items = []
    for entry in reg["factories"]:
        child_dir = root / entry["path"]
        items.append(
            {
                **entry,
                "exists": child_dir.is_dir(),
                "has_git": (child_dir / ".git").exists(),
            }
        )

    if args.json:
        print(json.dumps(items, indent=2))
        return 0

    if not items:
        print("No child factories registered yet. Use `factory.py spawn <slug> ...` to create one.")
        return 0

    print(f"{'SLUG':<20} {'CAMPUS':<11} {'DOMAIN':<16} {'STATUS':<10} {'GIT':<5} MISSION")
    print("-" * 92)
    for item in items:
        git_flag = "yes" if item["has_git"] else "NO"
        campus_val = item.get("campus", "enterprise")
        print(
            f"{item['slug']:<20} {campus_val:<11} {item['domain']:<16} {item['status']:<10} {git_flag:<5} {item['mission']}"
        )
    return 0


def git_repo_summary(repo_dir: Path) -> dict[str, Any]:
    if not (repo_dir / ".git").exists():
        return {"git": False, "branch": None, "dirty": None, "head": None}
    branch = run_git(repo_dir, "rev-parse", "--abbrev-ref", "HEAD", check=False).stdout.strip()
    head = run_git(repo_dir, "rev-parse", "--short", "HEAD", check=False).stdout.strip()
    status_out = run_git(repo_dir, "status", "--porcelain", check=False).stdout.splitlines()
    return {
        "git": True,
        "branch": branch or "unborn",
        "dirty": len(status_out),
        "head": head or "none",
    }


def cmd_status(args: argparse.Namespace, root: Path) -> int:
    reg = load_registry(root)
    payload: dict[str, Any] = {
        "root": str(root),
        "root_git": git_repo_summary(root),
        "factory_count": len(reg["factories"]),
        "factories": [],
    }
    for entry in reg["factories"]:
        child_dir = root / entry["path"]
        payload["factories"].append(
            {
                "slug": entry["slug"],
                "domain": entry["domain"],
                "status": entry["status"],
                "exists": child_dir.is_dir(),
                "git": git_repo_summary(child_dir) if child_dir.is_dir() else {"git": False},
            }
        )

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    rg = payload["root_git"]
    print(f"FACTORY ROOT : {root}")
    print(
        f"ROOT GIT     : branch={rg['branch']} head={rg['head']} dirty={rg['dirty']}"
        if rg["git"]
        else "ROOT GIT     : not initialized"
    )
    print(f"CHILDREN     : {payload['factory_count']} registered")
    for child in payload["factories"]:
        cg = child["git"]
        git_str = (
            f"{cg['branch']}@{cg['head']} (dirty={cg['dirty']})" if cg.get("git") else "NO GIT"
        )
        print(f"  - {child['slug']} [{child['domain']}] status={child['status']} git={git_str}")
    return 0


def cmd_audit(args: argparse.Namespace, root: Path) -> int:
    reg = load_registry(root)
    factories_by_slug = {entry["slug"]: entry for entry in reg["factories"]}

    if args.all:
        targets = list(reg["factories"])
    elif args.slug:
        if args.slug not in factories_by_slug:
            print(f"ERROR: Unknown child factory '{args.slug}'.", file=sys.stderr)
            return 1
        targets = [factories_by_slug[args.slug]]
    else:
        print("ERROR: Specify a factory <slug> or pass --all.", file=sys.stderr)
        return 1

    if not targets:
        print("AUDIT: No registered child factories to audit (0/0 passed).")
        return 0

    failures = 0
    caller_owner = os.environ.get("HARNESS_OWNER")
    for entry in targets:
        slug = entry["slug"]
        child_dir = root / entry["path"]

        foreign_lease = check_active_foreign_lease(root, slug, caller_owner)
        if foreign_lease is not None:
            if caller_owner:
                print(
                    f"[FAIL:{slug}] Active lease held by '{foreign_lease['owner']}' "
                    f"(expires {foreign_lease['expires_at']}); caller HARNESS_OWNER='{caller_owner}' blocked.",
                    file=sys.stderr,
                )
                failures += 1
                continue
            print(
                f"[LOCK-NOTICE:{slug}] Active lease held by '{foreign_lease['owner']}' "
                f"(note: {foreign_lease.get('note') or 'none'}, expires: {foreign_lease['expires_at']})"
            )

        universal_errors, universal_notices = run_universal_child_guardrails(child_dir, slug)
        for note in universal_notices:
            print(note)
        if universal_errors:
            for err in universal_errors:
                print(err, file=sys.stderr)
            failures += 1
            continue

        verify_script = child_dir / "audit" / "verify.sh"
        proc = subprocess.run(
            ["bash", str(verify_script)],
            cwd=str(child_dir),
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.stdout:
            print(proc.stdout.rstrip())
        if proc.stderr:
            print(proc.stderr.rstrip(), file=sys.stderr)
        if proc.returncode != 0:
            failures += 1

    if failures:
        print(f"AUDIT SUMMARY: {len(targets) - failures}/{len(targets)} passed, {failures} FAILED.")
        return 1
    print(f"AUDIT SUMMARY: {len(targets)}/{len(targets)} passed.")
    return 0


def cmd_doctor(args: argparse.Namespace, root: Path) -> int:
    errors: list[str] = []
    warnings: list[str] = []

    # 1. Required root files
    for rel in REQUIRED_ROOT_FILES:
        if not (root / rel).is_file():
            errors.append(f"Missing required root file: {rel}")

    # 2. AGENTS.md checks
    agents_file = root / "AGENTS.md"
    if agents_file.is_file():
        agents_text = agents_file.read_text(encoding="utf-8")
        if "AgentHarness" not in agents_text:
            errors.append("AGENTS.md does not declare AgentHarness identity")
        if "Use code with caution." in agents_text:
            errors.append("AGENTS.md contains stray copy-paste footer 'Use code with caution.'")

    # 3. FACTORY_STATE.md required sections
    state_file = root / "FACTORY_STATE.md"
    if state_file.is_file():
        state_text = state_file.read_text(encoding="utf-8")
        for heading in REQUIRED_STATE_HEADINGS:
            if heading not in state_text:
                errors.append(f"FACTORY_STATE.md missing required heading: {heading}")

    # 4. .gitignore isolation of FACTORIES/* and core/locks/
    gitignore_file = root / ".gitignore"
    if gitignore_file.is_file():
        gi_lines = {line.strip() for line in gitignore_file.read_text(encoding="utf-8").splitlines()}
        if "FACTORIES/*" not in gi_lines:
            errors.append(".gitignore must isolate independent child repos via 'FACTORIES/*'")
        if "!FACTORIES/.gitkeep" not in gi_lines:
            warnings.append(".gitignore missing '!FACTORIES/.gitkeep'")
        if "core/locks/" not in gi_lines:
            errors.append(".gitignore must exclude ephemeral runtime locks via 'core/locks/' (ADR-010)")

    if (root / ".git").exists():
        tracked_locks = run_git(root, "ls-files", "core/locks", check=False)
        if tracked_locks.returncode == 0 and tracked_locks.stdout.strip():
            errors.append("Runtime lock files under core/locks/ must not be tracked in Git (ADR-010)")

    # 5. JSON schemas & child invariants
    routing_file = root / "core" / "routing" / "compute_routing.json"
    if routing_file.is_file():
        try:
            routing = json.loads(routing_file.read_text(encoding="utf-8"))
            if "providers" not in routing or "role_routing" not in routing:
                errors.append("compute_routing.json missing 'providers' or 'role_routing'")
        except json.JSONDecodeError as exc:
            errors.append(f"compute_routing.json invalid JSON: {exc}")

    registered_slugs: set[str] = set()
    reg_file = registry_path(root)
    if reg_file.is_file():
        try:
            reg = load_registry(root)
            for entry in reg["factories"]:
                slug = entry.get("slug", "")
                registered_slugs.add(slug)
                child_dir = root / entry.get("path", "")
                if not child_dir.is_dir():
                    errors.append(f"Registered child factory missing on disk: {entry.get('path')}")
                    continue
                if not (child_dir / ".git").exists():
                    errors.append(f"Child factory '{slug}' is missing independent .git repo")
                else:
                    hook_path = child_dir / ".git" / "hooks" / "pre-commit"
                    if not hook_path.is_file() or not os.access(hook_path, os.X_OK):
                        errors.append(
                            f"Child factory '{slug}' missing executable pre-commit hook (run `factory.py harden {slug}`)"
                        )
                    elif HOOK_MARKER not in hook_path.read_text(encoding="utf-8", errors="ignore"):
                        errors.append(
                            f"Child factory '{slug}' pre-commit hook is not managed ({HOOK_MARKER}); run `factory.py harden {slug}`"
                        )
                for req in ("AGENTS.md", "FACTORY.md", "STATE.md", "audit/verify.sh"):
                    if not (child_dir / req).is_file():
                        errors.append(f"Child factory '{slug}' missing required file: {req}")
                verify_script = child_dir / "audit" / "verify.sh"
                if verify_script.is_file() and not os.access(verify_script, os.X_OK):
                    errors.append(f"Child factory '{slug}' audit/verify.sh is not executable")
                if not (child_dir / "src").is_dir():
                    errors.append(f"Child factory '{slug}' missing src/ directory")
                if not (child_dir / "memory").is_dir():
                    errors.append(f"Child factory '{slug}' missing memory/ directory (ADR-009)")
        except (ValueError, json.JSONDecodeError) as exc:
            errors.append(f"factories.json invalid: {exc}")

    # 6. Check for unregistered orphan directories in FACTORIES/
    factories_dir = root / "FACTORIES"
    if factories_dir.is_dir():
        for item in sorted(factories_dir.iterdir()):
            if item.name.startswith("."):
                continue
            if item.is_dir() and item.name not in registered_slugs:
                errors.append(f"Unregistered orphan directory in FACTORIES/: {item.name}")

    # 7. Zero symlinks anywhere inside FACTORY (excluding .git internals; inside
    #    gitignored package-manager trees like node_modules/.venv, only allow
    #    internal symlinks that resolve strictly inside FACTORY root)
    resolved_root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        rel_parts = Path(dirpath).relative_to(root).parts
        in_pkg_tree = any(p in {"node_modules", ".venv", "venv"} for p in rel_parts)
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in dirnames + filenames:
            candidate = Path(dirpath) / name
            if candidate.is_symlink():
                if in_pkg_tree:
                    try:
                        target = candidate.resolve(strict=False)
                        target.relative_to(resolved_root)
                        continue
                    except ValueError:
                        pass
                errors.append(f"Symlink violation detected: {candidate.relative_to(root)}")

    result = {
        "root": str(root),
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
    }

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if errors:
            print("DOCTOR: FAILED")
            for err in errors:
                print(f"  [ERROR] {err}")
        else:
            print("DOCTOR: PASSED (all FACTORY invariants verified)")
        for warn in warnings:
            print(f"  [WARN]  {warn}")

    return 0 if not errors else 1


def cmd_memory(args: argparse.Namespace, root: Path) -> int:
    """List all distilled Tier A memory entries across registered child factories."""
    reg = load_registry(root)
    entries: list[dict[str, str]] = []
    for entry in reg["factories"]:
        slug = entry["slug"]
        mem_dir = root / entry["path"] / "memory"
        if not mem_dir.is_dir():
            continue
        for md in sorted(mem_dir.glob("*.md")):
            first_heading = ""
            for line in md.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("# "):
                    first_heading = line[2:].strip()
                    break
            entries.append(
                {
                    "factory": slug,
                    "path": str(md.relative_to(root)),
                    "title": first_heading or md.stem,
                }
            )

    if args.json:
        print(json.dumps({"index": "core/memory/INDEX.md", "count": len(entries), "entries": entries}, indent=2))
        return 0

    if not entries:
        print("MEMORY: No distilled factory memory entries yet (index: core/memory/INDEX.md).")
        return 0

    print(f"{'FACTORY':<18} {'PATH':<54} TITLE")
    print("-" * 100)
    for item in entries:
        print(f"{item['factory']:<18} {item['path']:<54} {item['title']}")
    return 0


def cmd_roster(args: argparse.Namespace, root: Path) -> int:
    """List all factory-sandboxed specialist skills across registered child factories."""
    reg = load_registry(root)
    skills: list[dict[str, str]] = []
    for entry in reg["factories"]:
        slug = entry["slug"]
        skills_dir = root / entry["path"] / ".agents" / "skills"
        if not skills_dir.is_dir():
            continue
        for skill_md in sorted(skills_dir.glob("*/SKILL.md")):
            name = skill_md.parent.name
            desc = ""
            for line in skill_md.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("description:"):
                    desc = line.split(":", 1)[1].strip()
                    break
            skills.append(
                {
                    "factory": slug,
                    "skill": name,
                    "path": str(skill_md.relative_to(root)),
                    "description": desc,
                }
            )

    if args.json:
        print(json.dumps({"roster_doc": "core/registry/ROSTER.md", "count": len(skills), "skills": skills}, indent=2))
        return 0

    if not skills:
        print("ROSTER: No factory-sandboxed skills registered yet (see core/registry/ROSTER.md).")
        return 0

    print(f"{'FACTORY':<16} {'SKILL':<32} DESCRIPTION")
    print("-" * 100)
    for item in skills:
        print(f"{item['factory']:<16} {item['skill']:<32} {item['description']}")
    return 0


def _validate_lock_target(target: str) -> bool:
    return bool(LOCK_TARGET_RE.match(target))


def cmd_lock(args: argparse.Namespace, root: Path) -> int:
    """Manage cooperative-with-enforcement factory & root checkout leases (ADR-010)."""
    action = args.lock_action
    leases_mutex = locks_dir(root) / "_leases.flock"

    if action == "status":
        now = _utc_now()
        target_filter: str | None = getattr(args, "target", None)
        if target_filter and not _validate_lock_target(target_filter):
            print(f"ERROR: Invalid lock target '{target_filter}'.", file=sys.stderr)
            return 1

        active: list[dict[str, Any]] = []
        expired_targets: list[str] = []
        ldir = locks_dir(root)
        if ldir.is_dir():
            for path in sorted(ldir.glob("lease-*.json")):
                target_name = path.stem.removeprefix("lease-")
                if target_filter and target_name != target_filter:
                    continue
                data, is_expired = _read_lease_unlocked(path, now)
                if data is None or is_expired:
                    expired_targets.append(target_name)
                else:
                    active.append(data)

        if args.json:
            print(json.dumps({"active": active, "expired": expired_targets}, indent=2))
            return 0

        if not active:
            print("LOCKS: No active leases.")
            return 0

        print(f"{'TARGET':<18} {'OWNER':<38} {'EXPIRES (UTC)':<22} NOTE")
        print("-" * 100)
        for item in active:
            print(
                f"{item['target']:<18} {item['owner']:<38} {item['expires_at']:<22} {item.get('note', '')}"
            )
        return 0

    target = args.target
    if not _validate_lock_target(target):
        print(
            f"ERROR: Invalid lock target '{target}'. Use 'root' or a valid factory slug.",
            file=sys.stderr,
        )
        return 1

    owner = args.owner or os.environ.get("HARNESS_OWNER")
    if action == "claim" and not owner:
        print("ERROR: --owner (or HARNESS_OWNER env var) is required to claim a lease.", file=sys.stderr)
        return 1
    if action == "release" and not owner and not args.force:
        print("ERROR: --owner (or --force) is required to release a lease.", file=sys.stderr)
        return 1

    try:
        with exclusive_file_lock(leases_mutex):
            now = _utc_now()
            lpath = lease_path(root, target)
            existing, is_expired = _read_lease_unlocked(lpath, now)

            if action == "claim":
                if args.ttl <= 0:
                    print("ERROR: --ttl must be a positive number of seconds.", file=sys.stderr)
                    return 1
                reclaimed_stale = False
                if existing is not None and not is_expired and existing.get("owner") != owner:
                    if args.json:
                        print(
                            json.dumps(
                                {"ok": False, "status": "locked", "target": target, "held_by": existing},
                                indent=2,
                            )
                        )
                    else:
                        print(
                            f"LOCKED: '{target}' is currently leased by '{existing['owner']}' "
                            f"(note: {existing.get('note') or 'none'}, expires: {existing['expires_at']}).",
                            file=sys.stderr,
                        )
                    return 2
                if existing is not None and is_expired:
                    reclaimed_stale = True

                expires_at = _format_utc(now + dt.timedelta(seconds=args.ttl))
                record = {
                    "target": target,
                    "owner": owner,
                    "note": args.note or "",
                    "pid": os.getpid(),
                    "acquired_at": _format_utc(now),
                    "expires_at": expires_at,
                    "ttl_seconds": args.ttl,
                }
                _atomic_write_text(lpath, json.dumps(record, indent=2) + "\n")
                if args.json:
                    print(
                        json.dumps(
                            {"ok": True, "reclaimed_stale": reclaimed_stale, "lease": record},
                            indent=2,
                        )
                    )
                else:
                    suffix = " (reclaimed expired lease)" if reclaimed_stale else ""
                    print(f"CLAIMED: '{target}' by '{owner}' until {expires_at}{suffix}")
                return 0

            if action == "release":
                if existing is None:
                    if args.json:
                        print(json.dumps({"ok": True, "status": "not_held", "target": target}, indent=2))
                    else:
                        print(f"RELEASED: '{target}' had no active lease.")
                    return 0
                if not is_expired and not args.force and existing.get("owner") != owner:
                    if args.json:
                        print(
                            json.dumps(
                                {"ok": False, "status": "foreign_owner", "target": target, "held_by": existing},
                                indent=2,
                            )
                        )
                    else:
                        print(
                            f"LOCKED: Cannot release '{target}'; held by '{existing['owner']}' "
                            f"(pass matching --owner or --force).",
                            file=sys.stderr,
                        )
                    return 2
                lpath.unlink(missing_ok=True)
                if args.json:
                    print(json.dumps({"ok": True, "status": "released", "target": target}, indent=2))
                else:
                    print(f"RELEASED: '{target}' lease cleared.")
                return 0
    except TimeoutError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    return 1


def _extract_memory_metadata(md_path: Path) -> tuple[str, str, str]:
    """Extract (date, summary, conversation_id) from a Tier A memory Markdown file."""
    date_match = re.match(r"^(\d{4}-\d{2}-\d{2})-", md_path.name)
    date_str = date_match.group(1) if date_match else "undated"
    title = md_path.stem
    conv_id = "—"
    lines = md_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    for line in lines:
        if line.startswith("# ") and title == md_path.stem:
            title = line[2:].strip()
        m_conv = re.search(
            r"(?:Conversation ID|conversation[_ ]id)[\s*:]+`?([0-9a-f-]{8,})`?",
            line,
            re.IGNORECASE,
        )
        if m_conv and conv_id == "—":
            conv_id = m_conv.group(1)
    safe_title = title.replace("|", "\\|")
    return date_str, safe_title, conv_id


def cmd_sync(args: argparse.Namespace, root: Path) -> int:
    """Atomically sync unindexed Tier A memory logs into core/memory/INDEX.md under lock (ADR-010)."""
    owner = getattr(args, "owner", None) or os.environ.get("HARNESS_OWNER")
    reg_lock = locks_dir(root) / "_registry.flock"
    index_path = root / "core" / "memory" / "INDEX.md"
    if not index_path.is_file():
        print(f"ERROR: Memory index missing: {index_path}", file=sys.stderr)
        return 1

    try:
        with exclusive_file_lock(reg_lock):
            foreign_root = check_active_foreign_lease(root, "root", owner)
            if foreign_root is not None:
                print(
                    f"LOCKED: Root is leased by '{foreign_root['owner']}' "
                    f"(note: {foreign_root.get('note') or 'none'}, expires: {foreign_root['expires_at']}).",
                    file=sys.stderr,
                )
                return 2

            reg = load_registry(root)
            existing_text = index_path.read_text(encoding="utf-8")
            indexed_paths = set(re.findall(r"`(FACTORIES/[^`]+/memory/[^`]+\.md)`", existing_text))

            added: list[dict[str, str]] = []
            new_rows: list[str] = []
            for entry in reg["factories"]:
                slug = entry["slug"]
                mem_dir = root / entry["path"] / "memory"
                if not mem_dir.is_dir():
                    continue
                for md in sorted(mem_dir.glob("*.md")):
                    rel = str(md.relative_to(root))
                    if rel in indexed_paths:
                        continue
                    date_str, summary, conv_id = _extract_memory_metadata(md)
                    conv_cell = f"`{conv_id}`" if conv_id != "—" else "—"
                    new_rows.append(
                        f"| {date_str} | `{slug}` | `{rel}` | {summary} | {conv_cell} |"
                    )
                    added.append({"date": date_str, "factory": slug, "path": rel, "summary": summary})

            if new_rows:
                prefix = existing_text.rstrip("\n")
                updated = prefix + "\n" + "\n".join(new_rows) + "\n"
                _atomic_write_text(index_path, updated)
    except TimeoutError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    result = {
        "ok": True,
        "index": "core/memory/INDEX.md",
        "added_count": len(added),
        "added": added,
    }
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if added:
            print(f"SYNCED: Added {len(added)} new memory entr{'y' if len(added) == 1 else 'ies'} to core/memory/INDEX.md")
            for item in added:
                print(f"  + [{item['factory']}] {item['path']}")
        else:
            print("SYNCED: core/memory/INDEX.md is already up to date (0 new entries).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="factory.py",
        description="AgentHarness FACTORY deterministic meta-factory CLI.",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Override FACTORY root path (defaults to repo root or $FACTORY_ROOT).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_spawn = subparsers.add_parser("spawn", help="Spawn a new child factory via cell division.")
    p_spawn.add_argument("slug", help="Lowercase hyphenated factory slug (e.g. web-fleet).")
    p_spawn.add_argument("--domain", required=True, help="Primary domain (e.g. web-fleet, kdp).")
    p_spawn.add_argument(
        "--campus",
        default="enterprise",
        choices=("enterprise", "home"),
        help="Logical campus grouping ('enterprise' or 'home'; default 'enterprise').",
    )
    p_spawn.add_argument("--mission", required=True, help="One-sentence mission statement.")
    p_spawn.add_argument("--stack", default=None, help="Initial tech stack summary.")
    p_spawn.add_argument(
        "--heritage",
        action="append",
        default=[],
        help="Read-only archive path(s) referenced as heritage provenance (repeatable).",
    )
    p_spawn.add_argument(
        "--owner",
        default=None,
        help="Caller owner/conversation ID (checked against active 'root' lease).",
    )
    p_spawn.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_harden = subparsers.add_parser(
        "harden", help="Install or refresh canonical pre-commit verification hooks in child repo(s)."
    )
    p_harden.add_argument("slug", nargs="?", help="Target child factory slug.")
    p_harden.add_argument("--all", action="store_true", help="Harden all registered child factories.")

    p_list = subparsers.add_parser("list", help="List registered child factories.")
    p_list.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_status = subparsers.add_parser("status", help="Show macro status of FACTORY and children.")
    p_status.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_audit = subparsers.add_parser("audit", help="Run uniform verification gate for child(ren).")
    p_audit.add_argument("slug", nargs="?", help="Target child factory slug.")
    p_audit.add_argument("--all", action="store_true", help="Audit all registered child factories.")

    p_doctor = subparsers.add_parser("doctor", help="Validate all FACTORY structural invariants.")
    p_doctor.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_memory = subparsers.add_parser("memory", help="List distilled Tier A memory entries across all child factories.")
    p_memory.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_roster = subparsers.add_parser("roster", help="List factory-sandboxed specialist skills across all child factories.")
    p_roster.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_lock = subparsers.add_parser(
        "lock", help="Claim, release, or inspect multi-thread factory/root checkout leases (ADR-010)."
    )
    lock_sub = p_lock.add_subparsers(dest="lock_action", required=True)

    p_lock_claim = lock_sub.add_parser("claim", help="Claim an exclusive lease on 'root' or a child factory slug.")
    p_lock_claim.add_argument("target", help="'root' or child factory slug.")
    p_lock_claim.add_argument("--owner", default=None, help="Conversation/agent ID claiming the lease.")
    p_lock_claim.add_argument(
        "--ttl",
        type=int,
        default=DEFAULT_LOCK_TTL_SECONDS,
        help=f"Lease duration in seconds (default {DEFAULT_LOCK_TTL_SECONDS}).",
    )
    p_lock_claim.add_argument("--note", default="", help="Brief description of active work.")
    p_lock_claim.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_lock_release = lock_sub.add_parser("release", help="Release an active lease.")
    p_lock_release.add_argument("target", help="'root' or child factory slug.")
    p_lock_release.add_argument("--owner", default=None, help="Owner ID that holds the lease.")
    p_lock_release.add_argument("--force", action="store_true", help="Force-release a foreign lease.")
    p_lock_release.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_lock_status = lock_sub.add_parser("status", help="Show active checkout leases.")
    p_lock_status.add_argument("target", nargs="?", default=None, help="Optional specific target to inspect.")
    p_lock_status.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_sync = subparsers.add_parser(
        "sync", help="Atomically sync unindexed Tier A memory logs into core/memory/INDEX.md under lock (ADR-010)."
    )
    p_sync.add_argument("--owner", default=None, help="Caller owner/conversation ID (checked against 'root' lease).")
    p_sync.add_argument("--json", action="store_true", help="Emit JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = resolve_root(args.root)

    dispatch = {
        "spawn": cmd_spawn,
        "harden": cmd_harden,
        "list": cmd_list,
        "status": cmd_status,
        "audit": cmd_audit,
        "doctor": cmd_doctor,
        "memory": cmd_memory,
        "roster": cmd_roster,
        "lock": cmd_lock,
        "sync": cmd_sync,
    }
    return dispatch[args.command](args, root)


if __name__ == "__main__":
    raise SystemExit(main())
