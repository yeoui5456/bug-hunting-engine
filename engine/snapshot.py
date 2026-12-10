"""Immutable baseline source snapshotter and SHA-256 manifest verifier."""
from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import atomic_write_json


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SourceSnapshotManager:
    """Creates and verifies a fixed baseline copy of the target project."""

    def __init__(
        self,
        snapshot_dir: Path,
        manifest_path: Path,
        *,
        include_subdirs: List[str],
        include_extensions: List[str],
        exclude_dirs: List[str],
        exclude_files: List[str],
    ) -> None:
        self.snapshot_dir = Path(snapshot_dir)
        self.manifest_path = Path(manifest_path)
        self.include_subdirs = include_subdirs
        self.include_extensions = {e.lower() for e in include_extensions}
        self.exclude_dirs = set(exclude_dirs)
        self.exclude_files = set(exclude_files)

    def _collect_source_files(self, target_root: Path, selected_paths: Optional[List[str]] = None) -> List[Path]:
        collected: List[Path] = []
        seen: set[Path] = set()

        def _add(fp: Path) -> None:
            rp = fp.resolve()
            if rp not in seen and rp.is_relative_to(target_root):
                seen.add(rp)
                collected.append(fp)

        if selected_paths is not None:
            for raw in selected_paths:
                rel = str(raw).replace("\\", "/").strip().strip("/")
                if not rel:
                    continue
                cand = (target_root / rel).resolve()
                if not cand.exists() or not cand.is_relative_to(target_root):
                    continue
                if cand.is_file():
                    if cand.name not in self.exclude_files and (
                        cand.suffix.lower() in self.include_extensions
                        or cand.name in ("requirements.txt", "pyproject.toml")
                    ):
                        _add(cand)
                elif cand.is_dir():
                    for dirpath, dirnames, filenames in os.walk(cand):
                        dirnames[:] = sorted(d for d in dirnames if d not in self.exclude_dirs)
                        for fn in sorted(filenames):
                            if fn in self.exclude_files:
                                continue
                            fp = Path(dirpath) / fn
                            if fp.suffix.lower() in self.include_extensions:
                                _add(fp)
            collected.sort()
            return collected

        roots: List[Path] = []
        if self.include_subdirs:
            for sub in self.include_subdirs:
                cand = target_root / sub
                if cand.exists():
                    roots.append(cand)
        if not roots:
            roots = [target_root]

        for base in roots:
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = sorted(d for d in dirnames if d not in self.exclude_dirs)
                for fn in sorted(filenames):
                    if fn in self.exclude_files:
                        continue
                    fp = Path(dirpath) / fn
                    if fp.suffix.lower() in self.include_extensions:
                        _add(fp)

        # Include root-level thin scripts/configs if present
        for item in sorted(target_root.iterdir()):
            if item.is_file() and item.name not in self.exclude_files:
                if item.suffix.lower() in self.include_extensions or item.name in ("requirements.txt", "pyproject.toml"):
                    _add(item)
        return collected

    def prepare_snapshot(
        self,
        target_root: Path,
        *,
        force_refresh: bool = False,
        selected_paths: Optional[List[str]] = None,
    ) -> Tuple[str, Dict[str, str]]:
        target_root = Path(target_root).resolve()
        if not target_root.exists():
            raise FileNotFoundError(f"Target project not found: {target_root}")

        norm_selected: Optional[List[str]] = (
            sorted({str(p).replace("\\", "/").strip().strip("/") for p in selected_paths if str(p).strip()})
            if selected_paths is not None
            else None
        )

        if not force_refresh and self.manifest_path.exists() and self.snapshot_dir.exists():
            import json
            manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            if (
                str(manifest.get("target_root")) == str(target_root)
                and (norm_selected is None or manifest.get("selected_paths") == norm_selected)
                and manifest.get("files")
            ):
                ok, err = self.verify_integrity()
                if ok:
                    return str(manifest["manifest_sha256"]), dict(manifest["files"])
                raise RuntimeError(f"Baseline snapshot tampered before resume: {err}")

        if self.snapshot_dir.exists():
            shutil.rmtree(self.snapshot_dir)
        self.snapshot_dir.mkdir(parents=True, exist_ok=True)

        file_hashes: Dict[str, str] = {}
        files = self._collect_source_files(target_root, selected_paths=norm_selected)
        if not files:
            raise ValueError("No matching source files found for selected target/paths.")
        for src_file in files:
            rel = src_file.relative_to(target_root).as_posix()
            dst = self.snapshot_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            raw = src_file.read_bytes()
            dst.write_bytes(raw)
            file_hashes[rel] = _sha256_bytes(raw)

        combined = "\n".join(f"{k}:{file_hashes[k]}" for k in sorted(file_hashes))
        manifest_sha256 = _sha256_bytes(combined.encode("utf-8"))
        atomic_write_json(
            self.manifest_path,
            {
                "target_root": str(target_root),
                "snapshot_dir": str(self.snapshot_dir),
                "selected_paths": norm_selected,
                "file_count": len(file_hashes),
                "manifest_sha256": manifest_sha256,
                "files": file_hashes,
            },
        )
        return manifest_sha256, file_hashes

    def verify_integrity(self) -> Tuple[bool, str]:
        if not self.manifest_path.exists():
            return False, "manifest missing"
        import json
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        expected_files: Dict[str, str] = manifest.get("files") or {}
        if not expected_files:
            return False, "manifest contains 0 files"
        for rel, expected_hash in expected_files.items():
            fp = self.snapshot_dir / rel
            if not fp.exists():
                return False, f"missing snapshot file: {rel}"
            actual = _sha256_bytes(fp.read_bytes())
            if actual != expected_hash:
                return False, f"hash mismatch: {rel}"
        return True, "ok"
