from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

from octo.msgpack import MsgPackReader

ASSET_BUNDLE_REQUEST_OPTIONS = "UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions"
KNOWN_KEYS = {
    "FixedKeyIdentifier": b"skduthDks9duFjksrpBmhf3Cs2lpKjsd",
}


def _path_suffix(path: str | Path) -> str:
    """Extract the 'Android/...' suffix from a bundle path."""
    normalized = str(path).replace("\\", "/")
    marker = "Android/"
    index = normalized.find(marker)
    if index >= 0:
        return normalized[index:]
    return Path(normalized).name


@dataclass(frozen=True)
class BundleRecord:
    entry_index: int
    internal_path: str
    bundle_name: str
    bundle_sub_id: str | None
    group_index: int
    provider_id: str
    helper_class: str | None

    @property
    def key(self) -> bytes:
        if self.bundle_sub_id not in KNOWN_KEYS:
            raise KeyError(f"unsupported bundle_sub_id: {self.bundle_sub_id}")
        return KNOWN_KEYS[self.bundle_sub_id]

    @classmethod
    def from_entry(
        cls,
        entry_index: int,
        entry: list[Any],
        catalog: dict[str, Any],
        type_index: dict[int, str],
    ) -> BundleRecord | None:
        string_registry = catalog["string_registry"]
        group_options_registry = catalog["group_options_registry"]
        extra_type_indices, extra_data_objects = catalog["extra_data"]
        internal_ids = catalog["internal_id"][1]
        provider_ids = catalog["provider_id"]

        (
            internal_id_index,
            provider_id_index,
            _dependency_index,
            _dependencies_hash,
            extra_data_index,
            _primary_key_index,
            _resource_type_index,
        ) = entry

        if not isinstance(extra_data_index, int) or extra_data_index < 0:
            return None
        type_id = extra_type_indices[extra_data_index]

        if not isinstance(type_id, int):
            return None
        type_name = type_index.get(type_id, "")

        if not type_name.startswith(ASSET_BUNDLE_REQUEST_OPTIONS):
            return None
        internal_path = internal_ids[internal_id_index]

        if not isinstance(internal_path, str) or ".bundle" not in internal_path:
            return None
        extra_data = extra_data_objects[extra_data_index]

        if not isinstance(extra_data, list) or len(extra_data) != 6:
            return None
        bundle_sub_id_index = extra_data[4]
        bundle_sub_id = None

        if isinstance(bundle_sub_id_index, int) and 0 <= bundle_sub_id_index < len(string_registry):
            bundle_sub_id = string_registry[bundle_sub_id_index]
        group_index = extra_data[5] if isinstance(extra_data[5], int) else -1
        group_options = group_options_registry[group_index] if 0 <= group_index < len(group_options_registry) else None

        helper_class = decode_helper_class(group_options, string_registry)
        return cls(
            entry_index=entry_index,
            internal_path=internal_path,
            bundle_name=extra_data[2],
            bundle_sub_id=bundle_sub_id,
            group_index=group_index,
            provider_id=provider_ids[provider_id_index],
            helper_class=helper_class,
        )


def decode_hex_string(value: str | None) -> str | None:
    if not value or len(value) % 2 != 0:
        return value
    if any(ch not in "0123456789abcdefABCDEF" for ch in value):
        return value
    try:
        return bytes.fromhex(value).decode("utf-8")
    except ValueError:
        return value


def validate_runtime_settings(root: Path) -> dict[str, Any]:
    settings_path = root / "settings.json"
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    formatter = settings["m_CatalogFormatterType"]["m_ClassName"]
    helper = settings["m_CatalogHelperTypeData"]["m_ObjectType"]["m_ClassName"]
    if formatter != "AddressableOcto.Formatter.MessagePackContentCatalogFormatter":
        raise ValueError(f"unexpected catalog formatter: {formatter}")
    if helper != "AddressableOcto.Helper.OctoDefaultCatalogHelper":
        raise ValueError(f"unexpected catalog helper: {helper}")
    return settings


def decrypt_catalog_bytes(encrypted_catalog: bytes) -> bytes:
    if len(encrypted_catalog) < 32:
        raise ValueError("catalog.bin is too small")
    key = encrypted_catalog[8:16] + encrypted_catalog[24:32] + encrypted_catalog[0:8] + encrypted_catalog[16:24]
    cipher = AES.new(key, AES.MODE_CBC, iv=b"\x00" * 16)
    return unpad(cipher.decrypt(encrypted_catalog[32:]), AES.block_size)


def parse_catalog_document(decrypted_catalog: bytes) -> tuple[dict[str, Any], list[Any]]:
    reader = MsgPackReader(decrypted_catalog)
    document = reader.read_obj()
    if not isinstance(document, dict):
        raise ValueError("catalog top-level document is not a map")
    trailing = []
    while reader.remaining() > 0:
        trailing.append(reader.read_obj())
    return document, trailing


def build_type_index(type_registry: list[Any]) -> dict[int, str]:
    _, assembly_groups = type_registry
    type_index: dict[int, str] = {}
    for assembly_name, types in assembly_groups:
        for type_id, type_name in types:
            type_index[int(type_id)] = f"{type_name}, {assembly_name}"
    return type_index


def decode_helper_class(group_options: Any, string_registry: list[str]) -> str | None:
    if not isinstance(group_options, list) or len(group_options) < 10:
        return None
    safe_serialized_type = group_options[9]
    if (
        not isinstance(safe_serialized_type, list)
        or len(safe_serialized_type) < 2
        or not all(isinstance(index, int) for index in safe_serialized_type[:2])
    ):
        return None
    _, class_index = safe_serialized_type[:2]
    if class_index < 0 or class_index >= len(string_registry):
        return None
    return decode_hex_string(string_registry[class_index])


def extract_bundle_records(catalog: dict[str, Any]) -> list[BundleRecord]:
    type_index = build_type_index(catalog["type_registry"])

    records: list[BundleRecord] = []
    for entry_index, entry in enumerate(catalog["entry"]):
        record = BundleRecord.from_entry(entry_index, entry, catalog, type_index)
        if record is not None:
            records.append(record)
    return records


def load_catalog_records(
    root: Path = Path("UnityDataAssetPack/assets/aa"),
) -> list[BundleRecord]:
    root = root.resolve()
    validate_runtime_settings(root)
    catalog_path = root / "catalog.bin"
    decrypted_catalog = decrypt_catalog_bytes(catalog_path.read_bytes())
    catalog, trailing_sections = parse_catalog_document(decrypted_catalog)
    if trailing_sections and trailing_sections[0] != "provider_data":
        raise ValueError("unexpected trailing catalog section layout")
    return extract_bundle_records(catalog)
