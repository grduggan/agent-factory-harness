"""Automated test suite for Agent Factory Harness CLI (core/bin/factory.py)."""

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
FACTORY_ROOT = REPO_ROOT / "tests" / "fixtures" / "minimal-root"
CLI_PATH = REPO_ROOT / "bin" / "harness.py"


def seed_minimal_factory(tmp_root: Path) -> None:
    """Copy real meta-factory root files into an isolated temp workspace."""
    for rel in (
        "AGENTS.md",
        "FACTORY_STATE.md",
        ".gitignore",
        "core/constitution/DNA.md",
        "core/dispatch/PROTOCOL.md",
        "core/memory/INDEX.md",
        "core/registry/ROSTER.md",
        "core/routing/compute_routing.json",
        "heritage/ARCHIVE_INDEX.md",
    ):
        src = FACTORY_ROOT / rel
        dst = tmp_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    cli_dst = tmp_root / "core" / "bin" / "factory.py"
    cli_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(CLI_PATH, cli_dst)
    reg_dst = tmp_root / "core" / "registry" / "factories.json"
    reg_dst.parent.mkdir(parents=True, exist_ok=True)
    reg_dst.write_text(json.dumps({"schema_version": "1.0", "factories": []}, indent=2), encoding="utf-8")
    (tmp_root / "FACTORIES").mkdir(parents=True, exist_ok=True)
    (tmp_root / "FACTORIES" / ".gitkeep").write_text("", encoding="utf-8")


def run_cli(
    tmp_root: Path, *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(CLI_PATH), "--root", str(tmp_root), *args],
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )


class FactoryCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        seed_minimal_factory(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_doctor_passes_on_clean_root(self) -> None:
        proc = run_cli(self.root, "doctor", "--json")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["errors"], [])

    def test_spawn_creates_independent_child_repo_hook_and_passes_audit_and_doctor(self) -> None:
        spawn = run_cli(
            self.root,
            "spawn",
            "web-fleet",
            "--domain",
            "web-cloudflare",
            "--mission",
            "Deploy static edge sites and preview environments.",
            "--stack",
            "Static HTML/CSS + Cloudflare Workers",
            "--heritage",
            "/path/to/archive/reference/domain-fleet.md",
            "--json",
        )
        self.assertEqual(spawn.returncode, 0, msg=spawn.stdout + spawn.stderr)
        record = json.loads(spawn.stdout)
        self.assertEqual(record["slug"], "web-fleet")

        child = self.root / "FACTORIES" / "web-fleet"
        self.assertTrue((child / ".git").is_dir())
        self.assertTrue((child / "AGENTS.md").is_file())
        self.assertTrue((child / "FACTORY.md").is_file())
        self.assertTrue((child / "STATE.md").is_file())
        self.assertTrue((child / "src").is_dir())
        self.assertTrue((child / "memory").is_dir())
        self.assertIn("intake/", (child / ".gitignore").read_text(encoding="utf-8"))
        self.assertTrue(os.access(child / "audit" / "verify.sh", os.X_OK))
        hook = child / ".git" / "hooks" / "pre-commit"
        self.assertTrue(hook.is_file() and os.access(hook, os.X_OK))

        # Audit child
        audit = run_cli(self.root, "audit", "web-fleet")
        self.assertEqual(audit.returncode, 0, msg=audit.stdout + audit.stderr)
        self.assertIn("[PASS:web-fleet]", audit.stdout)

        # Audit --all
        audit_all = run_cli(self.root, "audit", "--all")
        self.assertEqual(audit_all.returncode, 0, msg=audit_all.stdout + audit_all.stderr)

        # Doctor remains clean after spawn
        doctor = run_cli(self.root, "doctor")
        self.assertEqual(doctor.returncode, 0, msg=doctor.stdout + doctor.stderr)

        # List & status report spawned child
        listed = json.loads(run_cli(self.root, "list", "--json").stdout)
        self.assertEqual(len(listed), 1)
        self.assertTrue(listed[0]["has_git"])

        status = json.loads(run_cli(self.root, "status", "--json").stdout)
        self.assertEqual(status["factory_count"], 1)
        self.assertEqual(status["factories"][0]["slug"], "web-fleet")

    def test_spawn_rejects_invalid_and_duplicate_slugs(self) -> None:
        bad = run_cli(self.root, "spawn", "Bad_Slug!", "--domain", "x", "--mission", "y")
        self.assertNotEqual(bad.returncode, 0)

        first = run_cli(self.root, "spawn", "kdp-press", "--domain", "kdp", "--mission", "Publish books")
        self.assertEqual(first.returncode, 0, msg=first.stdout + first.stderr)

        dup = run_cli(self.root, "spawn", "kdp-press", "--domain", "kdp", "--mission", "Duplicate")
        self.assertNotEqual(dup.returncode, 0)

    def test_audit_propagates_failure_exit_code_and_pre_commit_blocks_commit(self) -> None:
        spawn = run_cli(self.root, "spawn", "demo-fail", "--domain", "demo", "--mission", "Test fail")
        self.assertEqual(spawn.returncode, 0, msg=spawn.stdout + spawn.stderr)

        child = self.root / "FACTORIES" / "demo-fail"
        verify_script = child / "audit" / "verify.sh"
        verify_script.write_text("#!/usr/bin/env bash\necho 'forced failure' >&2\nexit 2\n", encoding="utf-8")

        audit = run_cli(self.root, "audit", "demo-fail")
        self.assertNotEqual(audit.returncode, 0)
        self.assertIn("forced failure", audit.stderr)
        self.assertIn("AUDIT-TAMPER-NOTICE:demo-fail", audit.stdout)

        # Mechanical pre-commit hook must block committing broken work
        subprocess.run(["git", "add", "audit/verify.sh"], cwd=str(child), check=True)
        bad_commit = subprocess.run(
            ["git", "-c", "user.name=Test", "-c", "user.email=t@local", "commit", "-m", "try bypass"],
            cwd=str(child),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(bad_commit.returncode, 0)
        self.assertIn("forced failure", bad_commit.stderr)

    def test_central_secret_content_scanner_blocks_embedded_credentials(self) -> None:
        spawn = run_cli(self.root, "spawn", "sec-demo", "--domain", "demo", "--mission", "Secret scan test")
        self.assertEqual(spawn.returncode, 0, msg=spawn.stdout + spawn.stderr)

        child = self.root / "FACTORIES" / "sec-demo"
        leaked = child / "src" / "config.py"
        # Assemble synthetic token dynamically so this test file itself does not trip scanners
        fake_key = "AKIA" + "0123456789ABCDEF"
        leaked.write_text(f'AWS_KEY = "{fake_key}"\n', encoding="utf-8")
        subprocess.run(["git", "add", "src/config.py"], cwd=str(child), check=True)

        audit = run_cli(self.root, "audit", "sec-demo")
        self.assertNotEqual(audit.returncode, 0)
        self.assertIn("Potential secret detected", audit.stderr)

    def test_harden_restores_missing_pre_commit_hook_and_doctor_detects_missing_hook(self) -> None:
        spawn = run_cli(self.root, "spawn", "hook-demo", "--domain", "demo", "--mission", "Hook test")
        self.assertEqual(spawn.returncode, 0, msg=spawn.stdout + spawn.stderr)

        hook = self.root / "FACTORIES" / "hook-demo" / ".git" / "hooks" / "pre-commit"
        hook.unlink()

        doctor_fail = run_cli(self.root, "doctor", "--json")
        self.assertNotEqual(doctor_fail.returncode, 0)
        payload = json.loads(doctor_fail.stdout)
        self.assertTrue(any("pre-commit hook" in e for e in payload["errors"]))

        harden = run_cli(self.root, "harden", "--all")
        self.assertEqual(harden.returncode, 0, msg=harden.stdout + harden.stderr)
        self.assertIn("[HARDENED:hook-demo]", harden.stdout)

        doctor_ok = run_cli(self.root, "doctor")
        self.assertEqual(doctor_ok.returncode, 0, msg=doctor_ok.stdout + doctor_ok.stderr)

    def test_doctor_catches_symlink_and_orphan_violations(self) -> None:
        # Inject symlink leak
        (self.root / "bad_link").symlink_to(self.root / "AGENTS.md")
        # Inject unregistered orphan directory inside FACTORIES/
        (self.root / "FACTORIES" / "rogue-factory").mkdir()

        doctor = run_cli(self.root, "doctor", "--json")
        self.assertNotEqual(doctor.returncode, 0)
        payload = json.loads(doctor.stdout)
        joined = "\n".join(payload["errors"])
        self.assertIn("Symlink violation", joined)
        self.assertIn("rogue-factory", joined)

    def test_memory_command_discovers_distilled_factory_logs(self) -> None:
        spawn = run_cli(self.root, "spawn", "mem-demo", "--domain", "demo", "--mission", "Memory test")
        self.assertEqual(spawn.returncode, 0, msg=spawn.stdout + spawn.stderr)

        mem_file = self.root / "FACTORIES" / "mem-demo" / "memory" / "2026-12-10-kickoff.md"
        mem_file.write_text("# Session Memory :: Kickoff\n\n- Decision locked.\n", encoding="utf-8")

        res = run_cli(self.root, "memory", "--json")
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["entries"][0]["factory"], "mem-demo")
        self.assertEqual(payload["entries"][0]["title"], "Session Memory :: Kickoff")

    def test_roster_command_discovers_factory_scoped_skills(self) -> None:
        spawn = run_cli(self.root, "spawn", "skill-demo", "--domain", "demo", "--mission", "Roster test")
        self.assertEqual(spawn.returncode, 0, msg=spawn.stdout + spawn.stderr)

        skill_dir = self.root / "FACTORIES" / "skill-demo" / ".agents" / "skills" / "visual-qa"
        skill_dir.mkdir(parents=True, exist_ok=True)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: visual-qa\ndescription: Eyes-on browser QA verification.\n---\n# Visual QA\n",
            encoding="utf-8",
        )

        res = run_cli(self.root, "roster", "--json")
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["skills"][0]["factory"], "skill-demo")
        self.assertEqual(payload["skills"][0]["skill"], "visual-qa")

    def test_concurrent_spawns_serialize_cleanly_without_registry_loss(self) -> None:
        slugs = ["alpha-ops", "beta-ops", "gamma-ops", "delta-ops"]

        def _spawn(slug: str) -> subprocess.CompletedProcess[str]:
            return run_cli(
                self.root,
                "spawn",
                slug,
                "--domain",
                "parallel",
                "--mission",
                f"Parallel spawn test for {slug}",
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_spawn, slugs))

        for proc in results:
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

        listed = json.loads(run_cli(self.root, "list", "--json").stdout)
        found_slugs = {item["slug"] for item in listed}
        self.assertEqual(found_slugs, set(slugs))

        doctor = run_cli(self.root, "doctor")
        self.assertEqual(doctor.returncode, 0, msg=doctor.stdout + doctor.stderr)

    def test_lease_lifecycle_contention_owner_enforcement_and_expiry(self) -> None:
        spawn = run_cli(self.root, "spawn", "lease-demo", "--domain", "demo", "--mission", "Lease test")
        self.assertEqual(spawn.returncode, 0, msg=spawn.stdout + spawn.stderr)

        # Claim by conv-A succeeds
        c1 = run_cli(
            self.root, "lock", "claim", "lease-demo", "--owner", "conv-A", "--ttl", "60", "--note", "building", "--json"
        )
        self.assertEqual(c1.returncode, 0, msg=c1.stdout + c1.stderr)
        self.assertTrue(json.loads(c1.stdout)["ok"])

        # Contending claim by conv-B fails closed (exit 2)
        c2 = run_cli(self.root, "lock", "claim", "lease-demo", "--owner", "conv-B", "--json")
        self.assertEqual(c2.returncode, 2)
        self.assertEqual(json.loads(c2.stdout)["status"], "locked")

        # Audit enforces HARNESS_OWNER when set
        blocked_audit = run_cli(self.root, "audit", "lease-demo", env_extra={"HARNESS_OWNER": "conv-B"})
        self.assertNotEqual(blocked_audit.returncode, 0)
        self.assertIn("Active lease held by 'conv-A'", blocked_audit.stderr)

        allowed_audit = run_cli(self.root, "audit", "lease-demo", env_extra={"HARNESS_OWNER": "conv-A"})
        self.assertEqual(allowed_audit.returncode, 0, msg=allowed_audit.stdout + allowed_audit.stderr)

        # Foreign release fails closed (exit 2)
        bad_rel = run_cli(self.root, "lock", "release", "lease-demo", "--owner", "conv-B")
        self.assertEqual(bad_rel.returncode, 2)

        # Status lists active lease
        status = json.loads(run_cli(self.root, "lock", "status", "--json").stdout)
        self.assertEqual(len(status["active"]), 1)
        self.assertEqual(status["active"][0]["owner"], "conv-A")

        # Owner release succeeds
        good_rel = run_cli(self.root, "lock", "release", "lease-demo", "--owner", "conv-A")
        self.assertEqual(good_rel.returncode, 0, msg=good_rel.stdout + good_rel.stderr)

        # Short-TTL lease expires and self-heals on next claim
        short = run_cli(self.root, "lock", "claim", "lease-demo", "--owner", "conv-A", "--ttl", "1")
        self.assertEqual(short.returncode, 0, msg=short.stdout + short.stderr)
        time.sleep(1.2)
        reclaim = run_cli(self.root, "lock", "claim", "lease-demo", "--owner", "conv-B", "--json")
        self.assertEqual(reclaim.returncode, 0, msg=reclaim.stdout + reclaim.stderr)
        self.assertTrue(json.loads(reclaim.stdout)["reclaimed_stale"])

    def test_sync_indexes_memory_atomically_and_respects_root_lease(self) -> None:
        spawn = run_cli(self.root, "spawn", "sync-demo", "--domain", "demo", "--mission", "Sync test")
        self.assertEqual(spawn.returncode, 0, msg=spawn.stdout + spawn.stderr)

        mem_file = self.root / "FACTORIES" / "sync-demo" / "memory" / "2026-12-12-launch.md"
        mem_file.write_text(
            "# Sync Demo Launch\n\n- **Conversation ID:** `022b7bce-59fd-42a3-a5c8-cd6c11f8fc78`\n",
            encoding="utf-8",
        )

        # Hold root lease as conv-A
        claim = run_cli(self.root, "lock", "claim", "root", "--owner", "conv-A", "--note", "root update")
        self.assertEqual(claim.returncode, 0, msg=claim.stdout + claim.stderr)

        # conv-B cannot sync or spawn while root is leased by conv-A
        blocked_sync = run_cli(self.root, "sync", "--owner", "conv-B")
        self.assertEqual(blocked_sync.returncode, 2)
        blocked_spawn = run_cli(
            self.root, "spawn", "other-ops", "--domain", "demo", "--mission", "Blocked", "--owner", "conv-B"
        )
        self.assertEqual(blocked_spawn.returncode, 2)

        # conv-A sync succeeds and adds 1 row
        ok_sync = run_cli(self.root, "sync", "--owner", "conv-A", "--json")
        self.assertEqual(ok_sync.returncode, 0, msg=ok_sync.stdout + ok_sync.stderr)
        payload = json.loads(ok_sync.stdout)
        self.assertEqual(payload["added_count"], 1)

        index_text = (self.root / "core" / "memory" / "INDEX.md").read_text(encoding="utf-8")
        self.assertIn("`FACTORIES/sync-demo/memory/2026-12-12-launch.md`", index_text)
        self.assertIn("`022b7bce-59fd-42a3-a5c8-cd6c11f8fc78`", index_text)

        # Re-running sync is idempotent (0 new entries)
        second = json.loads(run_cli(self.root, "sync", "--owner", "conv-A", "--json").stdout)
        self.assertEqual(second["added_count"], 0)

    def test_doctor_flags_missing_locks_gitignore_rule(self) -> None:
        gi = self.root / ".gitignore"
        gi.write_text(
            "\n".join(line for line in gi.read_text(encoding="utf-8").splitlines() if line.strip() != "core/locks/")
            + "\n",
            encoding="utf-8",
        )
        doctor = run_cli(self.root, "doctor", "--json")
        self.assertNotEqual(doctor.returncode, 0)
        joined = "\n".join(json.loads(doctor.stdout)["errors"])
        self.assertIn("core/locks/", joined)

    def test_spawn_campus_tagging_defaults_and_home_override(self) -> None:
        ent = run_cli(self.root, "spawn", "work-demo", "--domain", "ops", "--mission", "Work", "--json")
        self.assertEqual(ent.returncode, 0, msg=ent.stdout + ent.stderr)
        self.assertEqual(json.loads(ent.stdout)["campus"], "enterprise")

        home = run_cli(
            self.root, "spawn", "home-demo", "--campus", "home", "--domain", "personal", "--mission", "Home", "--json"
        )
        self.assertEqual(home.returncode, 0, msg=home.stdout + home.stderr)
        self.assertEqual(json.loads(home.stdout)["campus"], "home")

        listed = run_cli(self.root, "list")
        self.assertEqual(listed.returncode, 0)
        self.assertIn("home", listed.stdout)
        self.assertIn("enterprise", listed.stdout)


if __name__ == "__main__":
    unittest.main()
