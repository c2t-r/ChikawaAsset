from __future__ import annotations

from pathlib import Path

from octo.catalog import BundleRecord
from octo.crypto import decrypt_bundle


class Bundle:
    path: Path
    decrypted: bytes
    record: BundleRecord

    def __init__(
        self,
        bundle_path: Path,
        record: BundleRecord,
    ) -> None:
        self.path = bundle_path.resolve()
        self.record = record
        self._decrypt()

    def _decrypt(self) -> None:
        encrypted = self.path.read_bytes()
        self.decrypted = decrypt_bundle(encrypted, self.record.key)

    def __repr__(self) -> str:
        return f"Bundle(path={self.path})"
