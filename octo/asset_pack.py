from __future__ import annotations

from pathlib import Path

from octo.bundle import Bundle
from octo.catalog import BundleRecord, _path_suffix, load_catalog_records


class AssetPack:
    root: Path
    records: list[BundleRecord]

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise FileNotFoundError(f"asset pack directory not found: {self.root}")
        self.records = load_catalog_records(self.root)

    def load(
        self,
        bundle_path: str | Path,
    ) -> Bundle:
        bundle_path = Path(bundle_path)
        if not bundle_path.exists():
            candidate = self.root / _path_suffix(bundle_path)
            if candidate.exists():
                bundle_path = candidate
        bundle_path = bundle_path.resolve()

        record = self._find_record(bundle_path)
        return Bundle(bundle_path, record)

    def _find_record(self, bundle_path: Path) -> BundleRecord:
        target_suffix = _path_suffix(bundle_path)
        exact = [r for r in self.records if _path_suffix(r.internal_path) == target_suffix]
        if len(exact) == 1:
            return exact[0]
        by_name = [r for r in self.records if Path(r.internal_path).name == bundle_path.name]
        if len(by_name) == 1:
            return by_name[0]
        raise ValueError(f"bundle not found in catalog: {bundle_path}")

    def __repr__(self) -> str:
        return f"AssetPack(root={self.root}, bundles={len(self.records)})"
