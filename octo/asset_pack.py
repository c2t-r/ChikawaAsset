from __future__ import annotations

from pathlib import Path

from octo.bundle import Bundle
from octo.catalog import AssetBundle, Catalog, load_catalog


class AssetPack:
    catalog_path: Path
    catalog: Catalog

    def __init__(self, catalog_path: str | Path) -> None:
        self.catalog_path = Path(catalog_path)
        if not self.catalog_path.is_file():
            raise FileNotFoundError(f"catalog.bin not found: {self.catalog_path}")

        self.catalog = load_catalog(self.catalog_path)

    def load(self, bundle_path: str | Path) -> Bundle:
        bundle_path = Path(bundle_path)
        if not bundle_path.exists():
            raise FileNotFoundError(f"bundle not found: {bundle_path}")

        record = self._find_record(bundle_path)
        return Bundle(bundle_path, record)

    def _find_record(self, bundle_path: Path) -> AssetBundle:
        target = bundle_path.name
        exact = [r for r in self.catalog.asset_bundle if r.bundle_file == target]
        if len(exact) == 1:
            return exact[0]
        else:
            raise ValueError(f"bundle not found in catalog: {bundle_path}")

    def __repr__(self) -> str:
        return f"AssetPack(root={self.catalog_path}, bundles={len(self.catalog.asset_bundle)})"
