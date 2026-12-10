"""API, path-traversal security, and selective snapshot tests for the Bug Hunting Web Console."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from starlette.testclient import TestClient

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from engine.snapshot import SourceSnapshotManager
import web_console


def test_selective_snapshot_filters_paths(tmp_path: Path):
    target = tmp_path / "repo"
    (target / "src" / "a").mkdir(parents=True)
    (target / "src" / "b").mkdir(parents=True)
    (target / "src" / "a" / "keep.py").write_text("x = 1\n", encoding="utf-8")
    (target / "src" / "b" / "skip.py").write_text("y = 2\n", encoding="utf-8")

    snap_dir = tmp_path / "snap"
    manifest_path = tmp_path / "manifest.json"
    mgr = SourceSnapshotManager(
        snap_dir,
        manifest_path,
        include_subdirs=["src"],
        include_extensions=[".py"],
        exclude_dirs=[".venv"],
        exclude_files=[],
    )
    sha, hashes = mgr.prepare_snapshot(target, force_refresh=True, selected_paths=["src/a", "../outside"])
    assert sha
    assert list(hashes.keys()) == ["src/a/keep.py"]
    assert (snap_dir / "src" / "a" / "keep.py").is_file()
    assert not (snap_dir / "src" / "b" / "skip.py").exists()


def test_web_console_security_and_endpoints(tmp_path: Path, monkeypatch):
    # Mount synthetic per-project reports cleanly so tests never rely on private workspace files
    rep_dir = tmp_path / "reports"
    (rep_dir / "alpha").mkdir(parents=True)
    (rep_dir / "beta").mkdir(parents=True)
    alpha_meta = json.dumps({"project_slug": "alpha", "report_version": 1, "target_root": "/tmp/alpha"})
    beta_meta = json.dumps({"project_slug": "beta", "report_version": 1, "target_root": "/tmp/beta"})
    (rep_dir / "alpha" / "final_report_v1.md").write_text(
        f"<!-- AUDIT_METADATA\n{alpha_meta}\n-->\n# Alpha v1\n", encoding="utf-8"
    )
    (rep_dir / "beta" / "final_report_v1.md").write_text(
        f"<!-- AUDIT_METADATA\n{beta_meta}\n-->\n# Beta v1\n", encoding="utf-8"
    )
    monkeypatch.setattr(web_console, "REPORTS_DIR", rep_dir)

    client = TestClient(web_console.app)

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "AURA // BUG-HUNTER" in r_home.text

    # Path traversal / outside-workspace defenses
    outside_path = r"C:\Windows" if os.name == "nt" else "/etc"
    assert client.get("/api/fs/roots", params={"path": outside_path}).status_code == 403
    assert client.get("/api/fs/tree", params={"root": outside_path}).status_code == 403
    assert client.get("/api/reports/read", params={"name": "../../etc/passwd"}).status_code == 400
    assert client.get("/api/logs/tail", params={"source": "invalid"}).status_code == 400

    # Presets, status, config, ledger, project-separated reports
    r_pre = client.get("/api/fs/presets")
    assert r_pre.status_code == 200
    assert r_pre.json()["workspace_root"] == str(web_console.ALLOWED_WORKSPACE_ROOT)

    r_tree = client.get("/api/fs/tree", params={"root": str(ENGINE_ROOT), "show_excluded": "0", "max_depth": "3"})
    assert r_tree.status_code == 200
    assert r_tree.json()["total_matching_files"] >= 5

    for ep in ("/api/status", "/api/ledger", "/api/reports/list", "/api/config"):
        resp = client.get(ep)
        assert resp.status_code == 200
        if ep == "/api/status":
            goff = resp.json().get("gpu_offload")
            assert isinstance(goff, dict)
            assert "offload_mode" in goff and "vram_total_mb" in goff
        elif ep == "/api/reports/list":
            rep_items = [r for r in resp.json().get("reports", []) if r.get("kind") == "final_report"]
            slugs = {r.get("project_slug") for r in rep_items}
            assert {"alpha", "beta"}.issubset(slugs)

    r_alpha = client.get("/api/reports/read", params={"name": "alpha/final_report_v1.md"})
    assert r_alpha.status_code == 200
    assert r_alpha.json()["metadata"].get("project_slug") == "alpha"
    assert r_alpha.json()["metadata"].get("report_version") == 1
