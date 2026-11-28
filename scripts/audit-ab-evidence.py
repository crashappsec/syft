#!/usr/bin/env python3
"""Deterministic anti-subterfuge auditor for Syft 21-ecosystem A/B results.

Independently verifies that an A/B `result.json` (and optional static AST
`cataloger-audit.json` + git repo history) contains real, complete, unskipped
evidence across all 21 Syft language ecosystems and multi-language live
collision proofs.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

OFFICIAL_V1_57_2_SHAS = {
    # anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
    "17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5",  # linux/amd64
    "2bbe674996bbe831dcc68fa50b0c5e68acd728c5d9da7cc68d88713a9ef6b748",  # linux/arm64
}

REQUIRED_21_ECOSYSTEMS = {
    "conda", "cpp", "dart", "dotnet", "elixir", "erlang", "golang",
    "haskell", "java", "javascript", "lua", "nix", "ocaml", "perl",
    "php", "prolog", "python", "r", "ruby", "rust", "swift",
}

REQUIRED_LIVE_COLLISION_ECOSYSTEMS = {"javascript", "python", "ruby", "cpp"}


def audit(
    result_path: Path,
    *,
    min_budget: int,
    audit_json_path: Path | None,
    git_repo_path: Path | None,
) -> dict[str, Any]:
    errors: list[str] = []
    if not result_path.is_file():
        return {"status": "fail", "errors": [f"result file not found: {result_path}"]}

    doc = json.loads(result_path.read_text(encoding="utf-8"))

    if doc.get("mode") != "ab":
        errors.append(f"expected mode='ab', got {doc.get('mode')!r}")
    if doc.get("finalized") is not True:
        errors.append("result.json is not finalized")
    if doc.get("error") is not None:
        errors.append(f"top-level error present: {doc.get('error')}")

    stock = doc.get("stock") or {}
    cand = doc.get("candidate") or {}
    stock_sha = str(stock.get("verified_sha256") or "").lower()
    cand_sha = str(cand.get("verified_sha256") or "").lower()

    if stock_sha not in OFFICIAL_V1_57_2_SHAS:
        errors.append(f"stock.verified_sha256 {stock_sha!r} is not an official pinned v1.57.2 binary SHA-256")
    if len(cand_sha) != 64:
        errors.append(f"candidate.verified_sha256 is invalid: {cand_sha!r}")
    if stock_sha and cand_sha and stock_sha == cand_sha:
        errors.append("stock and candidate binaries have identical SHA-256 (invalid A/B comparison)")
    if not stock.get("observed_version") or not cand.get("observed_version"):
        errors.append("missing observed_version for stock or candidate")

    summary = doc.get("summary") or {}
    cases = doc.get("cases") or {}
    if summary.get("total") != len(cases) or len(cases) == 0:
        errors.append(f"summary.total ({summary.get('total')}) does not match cases count ({len(cases)})")
    if summary.get("failed", 0) != 0 or summary.get("errors", 0) != 0:
        errors.append(f"non-zero failures/errors in summary: {summary}")
    if summary.get("passed") != summary.get("total"):
        errors.append(f"passed ({summary.get('passed')}) != total ({summary.get('total')})")

    covered = {c.get("ecosystem") for c in cases.values() if isinstance(c, dict)}
    missing_ecos = sorted(REQUIRED_21_ECOSYSTEMS - covered)
    if missing_ecos:
        errors.append(f"missing required ecosystems: {missing_ecos}")

    reproduced_ecosystems: set[str] = set()
    collision_count = 0
    control_count = 0
    total_scans = 0

    for cid, c in cases.items():
        if not isinstance(c, dict):
            errors.append(f"{cid}: malformed case entry")
            continue
        if c.get("verdict") != "pass":
            errors.append(f"{cid}: verdict is {c.get('verdict')!r}, expected 'pass'")
        s_lane = c.get("stock") or {}
        k_lane = c.get("candidate") or {}
        total_scans += int(s_lane.get("completed_scans") or 0) + int(k_lane.get("completed_scans") or 0)

        if c.get("kind") == "collision":
            collision_count += 1
            if s_lane.get("verdict") != "reproduced":
                errors.append(f"{cid}: stock collision verdict={s_lane.get('verdict')!r}, expected 'reproduced'")
            if len(s_lane.get("observed_values") or []) < 2:
                errors.append(f"{cid}: stock collision recorded < 2 distinct observed_values")
            if k_lane.get("verdict") != "pass":
                errors.append(f"{cid}: candidate collision verdict={k_lane.get('verdict')!r}, expected 'pass'")
            c_done = int(k_lane.get("completed_scans") or 0)
            c_req = int(k_lane.get("required_budget") or 0)
            if c_done < min_budget or c_done != c_req:
                errors.append(f"{cid}: candidate completed_scans={c_done}, required={c_req}, min_budget={min_budget}")
            if len(k_lane.get("observed_values") or []) != 1:
                errors.append(f"{cid}: candidate expected exactly 1 observed value, got {k_lane.get('observed_values')!r}")
            reproduced_ecosystems.add(str(c.get("ecosystem")))
        else:
            control_count += 1
            for label, lane in (("stock", s_lane), ("candidate", k_lane)):
                if lane.get("verdict") != "pass":
                    errors.append(f"{cid}: {label} control verdict={lane.get('verdict')!r}")
                done = int(lane.get("completed_scans") or 0)
                req = int(lane.get("required_budget") or 0)
                if done < min_budget or done != req:
                    errors.append(f"{cid}: {label} completed_scans={done}, required={req}, min_budget={min_budget}")
                if not lane.get("canonical_packages"):
                    errors.append(f"{cid}: {label} control has empty canonical_packages")
            if s_lane.get("canonical_packages") != k_lane.get("canonical_packages"):
                errors.append(f"{cid}: control canonical_packages diverged between stock and candidate")

    missing_collision_ecos = sorted(REQUIRED_LIVE_COLLISION_ECOSYSTEMS - reproduced_ecosystems)
    if missing_collision_ecos:
        errors.append(f"missing live-reproduced collision proof for ecosystems: {missing_collision_ecos}")

    ast_summary = None
    if audit_json_path is not None:
        if not audit_json_path.is_file():
            errors.append(f"cataloger-audit.json not found: {audit_json_path}")
        else:
            ast_doc = json.loads(audit_json_path.read_text(encoding="utf-8"))
            ast_summary = {
                "packages_scanned": ast_doc.get("packages_scanned"),
                "total_map_ranges": ast_doc.get("total_map_ranges"),
                "order_sensitive": ast_doc.get("order_sensitive"),
                "order_independent": ast_doc.get("order_independent"),
            }
            if int(ast_doc.get("packages_scanned") or 0) <= 0:
                errors.append("cataloger-audit.json recorded 0 packages_scanned")
            if int(ast_doc.get("order_sensitive") or 0) != 0:
                errors.append(f"cataloger-audit.json has order_sensitive={ast_doc.get('order_sensitive')}")
            if int(ast_doc.get("total_map_ranges") or 0) <= 0:
                errors.append("cataloger-audit.json recorded 0 total_map_ranges")

    if git_repo_path is not None:
        proc = subprocess.run(
            ["git", "-C", str(git_repo_path), "log", "-n", "20", "--format=%H %s"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"git log failed for {git_repo_path}: {proc.stderr.strip()}")
        else:
            for line in proc.stdout.splitlines():
                low = line.lower()
                if "[skip ci]" in low or "[ci skip]" in low or "[no ci]" in low:
                    errors.append(f"skip-ci directive found in git history: {line}")

    return {
        "status": "pass" if not errors else "fail",
        "result_path": str(result_path),
        "stock_sha256": stock_sha,
        "candidate_sha256": cand_sha,
        "ecosystems_covered": len(REQUIRED_21_ECOSYSTEMS & covered),
        "collision_cases": collision_count,
        "live_reproduced_ecosystems": sorted(reproduced_ecosystems),
        "control_cases": control_count,
        "total_scans_recorded": total_scans,
        "ast_audit": ast_summary,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Audit Syft 21-ecosystem A/B evidence against subterfuge")
    p.add_argument("--result", required=True, help="Path to A/B result.json")
    p.add_argument("--min-budget", type=int, default=50, help="Minimum required scans per regression/control lane")
    p.add_argument("--audit-json", default=None, help="Optional path to cataloger-audit.json")
    p.add_argument("--git-repo", default=None, help="Optional git repository path to check for skip-ci directives")
    args = p.parse_args(argv)

    report = audit(
        Path(args.result),
        min_budget=args.min_budget,
        audit_json_path=Path(args.audit_json) if args.audit_json else None,
        git_repo_path=Path(args.git_repo) if args.git_repo else None,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
