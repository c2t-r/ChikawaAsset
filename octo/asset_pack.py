from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from octo.bundle import Bundle
from octo.catalog import AssetBundle, Catalog, load_catalog


class AssetPack:
    root: Path
    catalog: Catalog

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise FileNotFoundError(f"asset pack directory not found: {self.root}")
        self.catalog = load_catalog(self.root)

    def load(
        self,
        bundle_path: str | Path,
        *,
        key_resolver: Callable[[str], bytes] | None = None,
    ) -> Bundle:
        bundle_path = Path(bundle_path)
        if not bundle_path.exists():
            raise FileNotFoundError(f"bundle not found: {bundle_path}")

        record = self._find_record(bundle_path)
        return Bundle(bundle_path, record, key_resolver=key_resolver)

    def _find_record(self, bundle_path: Path) -> AssetBundle:
        target = bundle_path.name
        exact = [r for r in self.catalog.asset_bundle if r.bundle_file == target]
        if len(exact) == 1:
            return exact[0]
        else:
            raise ValueError(f"bundle not found in catalog: {bundle_path}")

    def __repr__(self) -> str:
        return f"AssetPack(root={self.root}, bundles={len(self.catalog.asset_bundle)})"
