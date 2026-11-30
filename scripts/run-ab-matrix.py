#!/usr/bin/env python3
"""Self-contained stdlib-only 21-ecosystem A/B determinism runner for Syft CI.

Compares a verified stock Syft binary against a verified candidate Syft binary
across all 21 language ecosystems, live collision cases, and multi-file
concurrent fixtures in `test/determinism/testdata/`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_SCAN_TIMEOUT = 60
DEFAULT_REPRO_BUDGET = 200
DEFAULT_AB_BUDGET = 50


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def clean_syft_env(base_tmp: Path, include_dev: bool = False) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SYFT_")}
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    env["SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES"] = "false"
    env["SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES"] = "true" if include_dev else "false"
    env["TMPDIR"] = str(base_tmp)
    env["XDG_CACHE_HOME"] = str(base_tmp / "cache")
    env["HOME"] = str(base_tmp / "home")
    (base_tmp / "cache").mkdir(parents=True, exist_ok=True)
    (base_tmp / "home").mkdir(parents=True, exist_ok=True)
    return env


def run_process_isolated(argv: list[str], *, env: dict[str, str], timeout_sec: int) -> str:
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.communicate(timeout=5)
        except Exception:
            pass
        raise RuntimeError(f"timeout after {timeout_sec}s running {' '.join(argv[:2])}")
    if proc.returncode != 0:
        detail = (stderr.strip() or stdout.strip())[:500]
        raise RuntimeError(f"scanner exited {proc.returncode}: {detail}")
    return stdout


def stage_binary(src: Path, expected_sha: str, stage_dir: Path, label: str, timeout_sec: int) -> tuple[Path, str, str]:
    if len(expected_sha) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected_sha):
        raise RuntimeError(f"{label}: invalid sha256 {expected_sha!r}")
    if not src.is_file():
        raise RuntimeError(f"{label}: binary missing at {src}")
    stage_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(stage_dir, 0o700)
    staged = stage_dir / f"{label}-syft"
    shutil.copyfile(src, staged)
    actual = sha256_file(staged)
    if actual.lower() != expected_sha.lower():
        staged.unlink(missing_ok=True)
        raise RuntimeError(f"{label}: sha256 mismatch (expected {expected_sha.lower()}, got {actual.lower()})")
    os.chmod(staged, stat.S_IRUSR | stat.S_IXUSR)
    with tempfile.TemporaryDirectory(prefix=f"syft-ver-{label}-") as td:
        ver = run_process_isolated([str(staged), "version"], env=clean_syft_env(Path(td)), timeout_sec=timeout_sec).strip()
    if not ver:
        raise RuntimeError(f"{label}: empty syft version output")
    return staged, actual.lower(), ver


def syft_scan_json(binary: Path, fixture_dir: Path, fmt: str, *, include_dev: bool, timeout_sec: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="syft-scan-") as td:
        raw = run_process_isolated(
            [str(binary), "scan", f"dir:{fixture_dir}", "-o", fmt],
            env=clean_syft_env(Path(td), include_dev=include_dev),
            timeout_sec=timeout_sec,
        )
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise RuntimeError(f"unexpected non-object JSON root from {fmt}")
    return parsed


def fingerprint_syft_json(doc: dict[str, Any]) -> tuple[str, list[list[str]], set[str], int]:
    arts = doc.get("artifacts")
    if not isinstance(arts, list):
        raise RuntimeError("missing syft-json artifacts list")
    normalized_arts = []
    present_keys: set[str] = set()
    for a in arts:
        cpes = sorted(
            c.get("cpe", "") if isinstance(c, dict) else str(c)
            for c in (a.get("cpes") or [])
        )
        lics = sorted(
            str(l.get("spdxExpression") or l.get("value") or "")
            if isinstance(l, dict)
            else str(l)
            for l in (a.get("licenses") or [])
        )
        normalized_arts.append({
            "id": str(a.get("id") or ""),
            "name": str(a.get("name") or ""),
            "version": str(a.get("version") or ""),
            "type": str(a.get("type") or ""),
            "purl": str(a.get("purl") or ""),
            "foundBy": str(a.get("foundBy") or ""),
            "licenses": lics,
            "cpes": cpes,
            "metadata": a.get("metadata"),
        })
        name = str(a.get("name") or "")
        ver = str(a.get("version") or "")
        present_keys.add(name)
        present_keys.add(f"{name}@{ver}")
    normalized_arts.sort(key=lambda x: (x["name"], x["version"], x["purl"], x["id"], json.dumps(x, sort_keys=True)))
    rels = sorted(
        [str(r.get("parent") or ""), str(r.get("child") or ""), str(r.get("type") or "")]
        for r in (doc.get("artifactRelationships") or [])
    )
    canonical = sorted([x["name"], x["version"], x["purl"]] for x in normalized_arts)
    fp = hashlib.sha256(
        json.dumps({"artifacts": normalized_arts, "relationships": rels}, sort_keys=True).encode()
    ).hexdigest()
    return fp, canonical, present_keys, len(rels)


def fingerprint_cyclonedx_paired(doc: dict[str, Any], min_pkgs: int) -> tuple[str, list[list[str]]]:
    comps = doc.get("components")
    if not isinstance(comps, list) or not comps:
        raise RuntimeError("empty or invalid cyclonedx-json components")
    pkg_comps = [c for c in comps if c.get("type") != "file" and (c.get("purl") or c.get("version"))]
    if len(pkg_comps) < min_pkgs:
        raise RuntimeError(f"expected >= {min_pkgs} CycloneDX package components, got {len(pkg_comps)}")
    paired = []
    canonical = []
    for c in pkg_comps:
        bom_ref = str(c.get("bom-ref") or "")
        if not bom_ref.strip():
            raise RuntimeError(f"component {c.get('name')!r} missing bom-ref")
        name = str(c.get("name") or "")
        ver = str(c.get("version") or "")
        purl = str(c.get("purl") or "")
        paired.append([name, ver, purl, bom_ref])
        canonical.append([name, ver, purl])
    paired.sort()
    canonical.sort()
    fp = hashlib.sha256(json.dumps(paired, sort_keys=True).encode()).hexdigest()
    return fp, canonical


def run_missing_package(binary: Path, case: dict[str, Any], fixtures_root: Path, *, mode: str, budget: int, timeout_sec: int) -> dict[str, Any]:
    fixture_dir = fixtures_root / case["fixture"]
    cataloger = case.get("cataloger")
    target = tuple(case["target_package"])
    req_prod = tuple(case["required_prod_package"])
    excl_dev = tuple(case["excluded_dev_package"])

    def get_pkgs(include_dev: bool) -> set[tuple[str, str]]:
        doc = syft_scan_json(binary, fixture_dir, "syft-json", include_dev=include_dev, timeout_sec=timeout_sec)
        arts = doc.get("artifacts") or []
        out = set()
        for a in arts:
            if cataloger and a.get("foundBy") != cataloger:
                continue
            out.add((str(a["name"]), str(a.get("version") or "")))
        return out

    ctrl = get_pkgs(include_dev=True)
    if not ({target, req_prod, excl_dev} <= ctrl):
        raise RuntimeError(f"{case['id']}: control scan missing expected packages (got {sorted(ctrl)})")

    state: dict[str, Any] = {
        "verdict": "pending",
        "required_budget": budget,
        "completed_scans": 0,
        "control_passed": True,
        "observed_values": [],
        "observations": [],
    }
    for scan_num in range(1, budget + 1):
        pkgs = get_pkgs(include_dev=False)
        if req_prod not in pkgs or excl_dev in pkgs:
            raise RuntimeError(f"{case['id']}: invalid prod scan {scan_num} (got {sorted(pkgs)})")
        obs = "present" if target in pkgs else "absent"
        state["completed_scans"] = scan_num
        if obs not in state["observed_values"]:
            state["observed_values"].append(obs)
            state["observations"].append({"scan": scan_num, "value": obs})
        if mode == "reproduction":
            if len(state["observed_values"]) >= 2:
                state["verdict"] = "reproduced"
                return state
        else:
            if obs != "present":
                state["verdict"] = "fail"
                return state
    state["verdict"] = "inconclusive" if mode == "reproduction" else "pass"
    return state


def verify_semantic_assertions(doc: dict[str, Any], case: dict[str, Any], scan_num: int) -> None:
    req_licenses: dict[str, list[str]] = case.get("required_licenses") or {}
    req_metadata: dict[str, dict[str, Any]] = case.get("required_metadata") or {}
    if not req_licenses and not req_metadata:
        return
    arts = doc.get("artifacts") or []
    by_pkg: dict[str, list[dict[str, Any]]] = {}
    for a in arts:
        key = f"{a.get('name') or ''}@{a.get('version') or ''}"
        by_pkg.setdefault(key, []).append(a)
    for pkg_key, want_lics in req_licenses.items():
        matches = by_pkg.get(pkg_key) or []
        if not matches:
            raise RuntimeError(f"{case['id']}: scan {scan_num} missing package {pkg_key!r} for required_licenses")
        found_lics: set[str] = set()
        for a in matches:
            for lic in (a.get("licenses") or []):
                if isinstance(lic, dict):
                    if lic.get("value"):
                        found_lics.add(str(lic["value"]))
                    if lic.get("spdxExpression"):
                        found_lics.add(str(lic["spdxExpression"]))
                elif lic:
                    found_lics.add(str(lic))
        for wl in want_lics:
            if wl not in found_lics:
                raise RuntimeError(f"{case['id']}: scan {scan_num} package {pkg_key!r} missing required license {wl!r} (got {sorted(found_lics)})")
    for pkg_key, want_fields in req_metadata.items():
        matches = by_pkg.get(pkg_key) or []
        if not matches:
            raise RuntimeError(f"{case['id']}: scan {scan_num} missing package {pkg_key!r} for required_metadata")
        for field, want_val in want_fields.items():
            matched = any(
                isinstance(a.get("metadata"), dict) and a["metadata"].get(field) == want_val
                for a in matches
            )
            if not matched:
                got_vals = [
                    a.get("metadata", {}).get(field) if isinstance(a.get("metadata"), dict) else None
                    for a in matches
                ]
                raise RuntimeError(
                    f"{case['id']}: scan {scan_num} package {pkg_key!r} metadata.{field} expected {want_val!r}, got {got_vals!r}"
                )


def run_changing_reference(binary: Path, case: dict[str, Any], fixtures_root: Path, *, mode: str, budget: int, timeout_sec: int) -> dict[str, Any]:
    fixture_dir = fixtures_root / case["fixture"]
    target = tuple(case["target_package"])
    target_purl = case["target_purl"]
    state: dict[str, Any] = {
        "verdict": "pending",
        "required_budget": budget,
        "completed_scans": 0,
        "observed_values": [],
        "observations": [],
    }
    if mode == "regression" and (case.get("required_licenses") or case.get("required_metadata")):
        syft_doc = syft_scan_json(binary, fixture_dir, "syft-json", include_dev=False, timeout_sec=timeout_sec)
        verify_semantic_assertions(syft_doc, case, 1)
    for scan_num in range(1, budget + 1):
        doc = syft_scan_json(binary, fixture_dir, "cyclonedx-json", include_dev=False, timeout_sec=timeout_sec)
        comps = doc.get("components") or []
        matches = [c for c in comps if (str(c.get("name") or ""), str(c.get("version") or "")) == target]
        if len(matches) != 1:
            raise RuntimeError(f"{case['id']}: expected 1 {target}, got {len(matches)}")
        purl = matches[0].get("purl")
        bom_ref = matches[0].get("bom-ref")
        if purl != target_purl or not isinstance(bom_ref, str) or not bom_ref.strip():
            raise RuntimeError(f"{case['id']}: bad purl={purl!r} or bom-ref={bom_ref!r}")
        state["completed_scans"] = scan_num
        if bom_ref not in state["observed_values"]:
            state["observed_values"].append(bom_ref)
            state["observations"].append({"scan": scan_num, "bom_ref": bom_ref, "purl": purl})
        if mode == "reproduction":
            if len(state["observed_values"]) >= 2:
                state["verdict"] = "reproduced"
                return state
        else:
            if len(state["observed_values"]) >= 2:
                state["verdict"] = "fail"
                return state
    state["verdict"] = "inconclusive" if mode == "reproduction" else "pass"
    return state


def run_syft_json_drift(binary: Path, case: dict[str, Any], fixtures_root: Path, *, mode: str, budget: int, timeout_sec: int) -> dict[str, Any]:
    fixture_dir = fixtures_root / case["fixture"]
    req_pkgs = list(case.get("required_packages") or [])
    min_pkgs = int(case.get("min_packages", 1))
    min_rels = int(case.get("min_relationships", 0))
    state: dict[str, Any] = {
        "verdict": "pending",
        "required_budget": budget,
        "completed_scans": 0,
        "observed_values": [],
        "observations": [],
    }
    for scan_num in range(1, budget + 1):
        doc = syft_scan_json(binary, fixture_dir, "syft-json", include_dev=False, timeout_sec=timeout_sec)
        fp, canonical, present_keys, rel_count = fingerprint_syft_json(doc)
        if mode == "regression":
            if len(canonical) < min_pkgs:
                raise RuntimeError(f"{case['id']}: scan {scan_num} expected >= {min_pkgs} pkgs, got {len(canonical)}")
            if rel_count < min_rels:
                raise RuntimeError(f"{case['id']}: scan {scan_num} expected >= {min_rels} relationships, got {rel_count}")
            for rp in req_pkgs:
                if rp not in present_keys:
                    raise RuntimeError(f"{case['id']}: scan {scan_num} missing required package {rp!r}")
            verify_semantic_assertions(doc, case, scan_num)
        state["completed_scans"] = scan_num
        if fp not in state["observed_values"]:
            state["observed_values"].append(fp)
            state["observations"].append({
                "scan": scan_num,
                "syft_json_fingerprint": fp,
                "package_count": len(canonical),
                "relationship_count": rel_count,
            })
        if mode == "reproduction":
            if len(state["observed_values"]) >= 2:
                state["verdict"] = "reproduced"
                return state
        else:
            if len(state["observed_values"]) >= 2:
                state["verdict"] = "fail"
                return state
    state["verdict"] = "inconclusive" if mode == "reproduction" else "pass"
    return state


def syft_scan_dual_json(binary: Path, fixture_dir: Path, *, include_dev: bool, timeout_sec: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run one Syft scan emitting both cyclonedx-json and syft-json from the same execution."""
    with tempfile.TemporaryDirectory(prefix="syft-scan-") as td:
        td_path = Path(td)
        cdx_file = td_path / "cdx.json"
        syft_file = td_path / "syft.json"
        run_process_isolated(
            [
                str(binary), "scan", f"dir:{fixture_dir}",
                "-o", f"cyclonedx-json={cdx_file}",
                "-o", f"syft-json={syft_file}",
            ],
            env=clean_syft_env(td_path, include_dev=include_dev),
            timeout_sec=timeout_sec,
        )
        cdx_doc = json.loads(cdx_file.read_text(encoding="utf-8"))
        syft_doc = json.loads(syft_file.read_text(encoding="utf-8"))
    if not isinstance(cdx_doc, dict) or not isinstance(syft_doc, dict):
        raise RuntimeError("unexpected non-object JSON root from dual scan")
    return cdx_doc, syft_doc


def run_control(binary: Path, case: dict[str, Any], fixtures_root: Path, *, budget: int, timeout_sec: int) -> dict[str, Any]:
    fixture_dir = fixtures_root / case["fixture"]
    min_pkgs = int(case.get("min_packages", 1))
    state: dict[str, Any] = {
        "verdict": "pending",
        "required_budget": budget,
        "completed_scans": 0,
        "canonical_packages": None,
        "paired_cdx_fingerprints": [],
        "syft_json_fingerprints": [],
        "observations": [],
    }
    for scan_num in range(1, budget + 1):
        cdx_doc, syft_doc = syft_scan_dual_json(binary, fixture_dir, include_dev=False, timeout_sec=timeout_sec)
        cdx_fp, canonical = fingerprint_cyclonedx_paired(cdx_doc, min_pkgs)
        syft_fp, _, _, rel_count = fingerprint_syft_json(syft_doc)
        state["completed_scans"] = scan_num
        if state["canonical_packages"] is None:
            state["canonical_packages"] = canonical
        if cdx_fp not in state["paired_cdx_fingerprints"]:
            state["paired_cdx_fingerprints"].append(cdx_fp)
        if syft_fp not in state["syft_json_fingerprints"]:
            state["syft_json_fingerprints"].append(syft_fp)
        if len(state["observations"]) == 0 or len(state["paired_cdx_fingerprints"]) > 1 or len(state["syft_json_fingerprints"]) > 1:
            state["observations"].append({
                "scan": scan_num,
                "paired_cdx_fingerprint": cdx_fp,
                "syft_json_fingerprint": syft_fp,
                "package_count": len(canonical),
                "relationship_count": rel_count,
            })
        if len(state["paired_cdx_fingerprints"]) > 1 or len(state["syft_json_fingerprints"]) > 1:
            state["verdict"] = "fail"
            return state
    state["verdict"] = "pass"
    return state


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Run 21-ecosystem Syft A/B determinism matrix")
    p.add_argument("--stock-syft", required=True)
    p.add_argument("--stock-sha256", required=True)
    p.add_argument("--stock-build", default="anchore/syft:v1.57.2")
    p.add_argument("--candidate-syft", required=True)
    p.add_argument("--candidate-sha256", required=True)
    p.add_argument("--candidate-build", default="crashappsec/syft")
    p.add_argument("--manifest", default="test/determinism/manifest.json")
    p.add_argument("--fixtures", default="test/determinism/testdata")
    p.add_argument("--output", required=True)
    p.add_argument("--budget", type=int, default=DEFAULT_AB_BUDGET)
    p.add_argument("--timeout", type=int, default=DEFAULT_SCAN_TIMEOUT)
    args = p.parse_args(argv)

    out_dir = Path(args.output)
    result_path = out_dir / "result.json"
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": "ab",
        "finalized": False,
        "started_at": utc_now(),
        "completed_at": None,
        "platform": platform.machine(),
        "stock": {"build": args.stock_build, "requested_sha256": args.stock_sha256.lower(), "observed_version": None},
        "candidate": {"build": args.candidate_build, "requested_sha256": args.candidate_sha256.lower(), "observed_version": None},
        "scan_budget": args.budget,
        "ecosystems_covered": [],
        "cases": {},
        "summary": {"total": 0, "passed": 0, "failed": 0, "errors": 0},
        "error": None,
    }

    try:
        stage_dir = out_dir / ".staged-bins"
        stock_bin, stock_sha, stock_ver = stage_binary(Path(args.stock_syft), args.stock_sha256, stage_dir, "stock", args.timeout)
        cand_bin, cand_sha, cand_ver = stage_binary(Path(args.candidate_syft), args.candidate_sha256, stage_dir, "candidate", args.timeout)
        result["stock"]["verified_sha256"] = stock_sha
        result["stock"]["observed_version"] = stock_ver
        result["candidate"]["verified_sha256"] = cand_sha
        result["candidate"]["observed_version"] = cand_ver

        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        cases = manifest["cases"]
        fixtures_root = Path(args.fixtures).resolve()
        result["ecosystems_covered"] = sorted({c["ecosystem"] for c in cases if c["ecosystem"] != "multi"})
        overall_ok = True

        dispatch = {
            "missing_package": run_missing_package,
            "changing_reference": run_changing_reference,
            "syft_json_drift": run_syft_json_drift,
        }

        def eval_case(case: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            cid = case["id"]
            kind = case["kind"]
            check = case["check"]
            t0 = time.monotonic()
            print(f"[AB] Running {cid} ({case['ecosystem']}, kind={kind}, check={check}, budget={args.budget})...", flush=True)
            stock_res = None
            cand_res = None
            try:
                if kind == "collision":
                    fn = dispatch[check]
                    stock_res = fn(stock_bin, case, fixtures_root, mode="reproduction", budget=max(args.budget, DEFAULT_REPRO_BUDGET), timeout_sec=args.timeout)
                    cand_res = fn(cand_bin, case, fixtures_root, mode="regression", budget=args.budget, timeout_sec=args.timeout)
                    if stock_res["verdict"] != "reproduced":
                        verdict = "fail"
                        reason = f"stock failed to reproduce collision (verdict={stock_res['verdict']})"
                    elif cand_res["verdict"] != "pass":
                        verdict = "fail"
                        reason = f"candidate failed regression check (verdict={cand_res['verdict']})"
                    else:
                        verdict = "pass"
                        reason = f"stock reproduced in {stock_res['completed_scans']} scans; candidate passed {cand_res['completed_scans']}/{args.budget} scans"
                else:
                    stock_res = run_control(stock_bin, case, fixtures_root, budget=args.budget, timeout_sec=args.timeout)
                    cand_res = run_control(cand_bin, case, fixtures_root, budget=args.budget, timeout_sec=args.timeout)
                    if stock_res["verdict"] != "pass":
                        verdict = "fail"
                        reason = f"stock control was non-deterministic (verdict={stock_res['verdict']})"
                    elif cand_res["verdict"] != "pass":
                        verdict = "fail"
                        reason = f"candidate control failed (verdict={cand_res['verdict']})"
                    elif stock_res["canonical_packages"] != cand_res["canonical_packages"]:
                        verdict = "fail"
                        reason = "candidate canonical (name, version, purl) diverged from stock"
                    else:
                        verdict = "pass"
                        reason = f"both stock and candidate passed {args.budget}/{args.budget} scans ({len(cand_res['canonical_packages'])} packages identical)"
            except Exception as exc:
                verdict = "error"
                reason = str(exc)

            elapsed = round(time.monotonic() - t0, 2)
            entry = {
                "ecosystem": case["ecosystem"],
                "kind": kind,
                "check": check,
                "verdict": verdict,
                "reason": reason,
                "elapsed_seconds": elapsed,
                "stock": stock_res,
                "candidate": cand_res,
            }
            print(f"[AB]   -> {cid}: {verdict.upper()} ({elapsed}s) — {reason}", flush=True)
            return cid, entry

        workers = max(1, min(os.cpu_count() or 2, 4))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(eval_case, c) for c in cases]
            for fut in as_completed(futs):
                cid, entry = fut.result()
                result["cases"][cid] = entry
                verdict = entry["verdict"]
                if verdict == "pass":
                    result["summary"]["passed"] += 1
                elif verdict == "error":
                    result["summary"]["errors"] += 1
                    overall_ok = False
                else:
                    result["summary"]["failed"] += 1
                    overall_ok = False
                result["summary"]["total"] += 1
                atomic_write_json(result_path, result)

        result["finalized"] = True
        result["completed_at"] = utc_now()
        atomic_write_json(result_path, result)
        if result["summary"]["errors"] > 0:
            return 2
        return 0 if overall_ok else 1
    except Exception as exc:
        result["error"] = {"message": str(exc)}
        result["finalized"] = True
        result["completed_at"] = utc_now()
        atomic_write_json(result_path, result)
        print(f"AB RUNNER ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
