from __future__ import annotations

from pathlib import Path

from octo.catalog import AssetBundle
from octo.crypto import decrypt_bundle

DEFAULT_BUNDLE_KEYS = {
    "FixedKeyIdentifier": b"skduthDks9duFjksrpBmhf3Cs2lpKjsd",
}


def resolve_bundle_key(bundle_sub_id: str) -> bytes:
    if bundle_sub_id in DEFAULT_BUNDLE_KEYS:
        return DEFAULT_BUNDLE_KEYS[bundle_sub_id]
    else:  # fallback
        return DEFAULT_BUNDLE_KEYS["FixedKeyIdentifier"]
        # raise KeyError(f"unsupported bundle_sub_id: {bundle_sub_id}")


class Bundle:
    path: Path
    decrypted: bytes
    record: AssetBundle

    def __init__(
        self,
        bundle_path: Path,
        record: AssetBundle,
    ) -> None:
        self.path = bundle_path.resolve()
        self.record = record
        self._decrypt()

    def _decrypt(self) -> None:
        encrypted = self.path.read_bytes()
        key = resolve_bundle_key(self.record.request_options.bundle_sub_id)
        self.decrypted = decrypt_bundle(encrypted, key)

    def __repr__(self) -> str:
        return f"Bundle(path={self.path})"
