from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import msgpack

from octo.crypto import decrypt_catalog_file

ASSET_LOAD_MODE_NAMES = {
    0: "RequestedAssetAndDependencies",
    1: "AllPackedAssetsAndDependencies",
}
ASSET_BUNDLE_PROVIDER_ID = "AddressableOcto.ResourceManagement.ResourceProviders.OctoAssetBundleProvider"
BUNDLED_ASSET_PROVIDER_ID = "AddressableOcto.ResourceManagement.ResourceProviders.OctoBundledAssetProvider"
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
class Entry:
    internal_id_index: int
    provider_id_index: int
    dependency_index: int
    dependencies_hash: int
    extra_data_index: int
    primary_key_index: int
    resource_type_index: int


@dataclass(frozen=True)
class KeyMapping:
    key_type_index: int
    key_value: Any
    location_indices: list[int]


@dataclass(frozen=True)
class Catalog:
    version: int
    catalog_provider_id: str | None
    catalog_build_result_hash: str | None
    type_names: list[str]
    string_registry: list[str]
    group_options_registry: list[Any]
    extra_type_indices: list[int]
    extra_values: list[Any]
    internal_id_prefixes: list[str]
    internal_ids: list[str]
    provider_ids: list[str]
    entries: list[Entry]
    key_mappings: list[KeyMapping]
    provider_data: list[Any]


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


def _expect_dict(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TypeError(f"{field_name} must be a dict, got {type(value).__name__}")
    return value


def _expect_list(value: Any, field_name: str) -> list[Any]:
    if not isinstance(value, list):
        raise TypeError(f"{field_name} must be a list, got {type(value).__name__}")
    return value


def _unpack_root_objects(data: bytes) -> tuple[dict[str, Any], str, list[Any]]:
    unpacker = msgpack.Unpacker(raw=False, strict_map_key=False)
    unpacker.feed(data)

    root = _expect_dict(next(unpacker), "root")
    provider_data_key = next(unpacker)
    provider_data_value = _expect_list(next(unpacker), "provider_data")

    if provider_data_key != "provider_data":
        raise ValueError(f"unexpected trailing key: {provider_data_key!r}")
    if unpacker.tell() != len(data):
        raise ValueError("unexpected trailing bytes after provider_data")
    return root, provider_data_key, provider_data_value


def _flatten_type_names(raw_type_registry: list[Any]) -> list[str]:
    if len(raw_type_registry) != 2:
        raise ValueError("type_registry must contain [total_type_count, assembly_groups]")

    total_type_count = int(raw_type_registry[0])
    assembly_groups = _expect_list(raw_type_registry[1], "type_registry.assembly_groups")
    type_names = ["<missing>"] * total_type_count

    for assembly_name, type_infos in assembly_groups:
        for type_index, type_name in _expect_list(type_infos, f"{assembly_name}.types"):
            type_names[int(type_index)] = f"{type_name} ({assembly_name})"

    return type_names


def parse_catalog(data: bytes) -> Catalog:
    root, _, provider_data = _unpack_root_objects(data)

    type_registry = _expect_list(root["type_registry"], "type_registry")
    extra_data = _expect_list(root["extra_data"], "extra_data")
    internal_id = _expect_list(root["internal_id"], "internal_id")

    entries = [
        Entry(
            internal_id_index=int(item[0]),
            provider_id_index=int(item[1]),
            dependency_index=int(item[2]),
            dependencies_hash=int(item[3]),
            extra_data_index=int(item[4]),
            primary_key_index=int(item[5]),
            resource_type_index=int(item[6]),
        )
        for item in _expect_list(root["entry"], "entry")
    ]

    key_mappings = [
        KeyMapping(
            key_type_index=int(item[0]),
            key_value=item[1],
            location_indices=[int(index) for index in item[2]],
        )
        for item in _expect_list(root["key"], "key")
    ]

    return Catalog(
        version=int(root["version"]),
        catalog_provider_id=root["catalog_provider_id"],
        catalog_build_result_hash=root["catalog_build_result_hash"],
        type_names=_flatten_type_names(type_registry),
        string_registry=[str(item) for item in _expect_list(root["string_registry"], "string_registry")],
        group_options_registry=_expect_list(root["group_options_registry"], "group_options_registry"),
        extra_type_indices=[int(item) for item in _expect_list(extra_data[0], "extra_data.type_indices")],
        extra_values=_expect_list(extra_data[1], "extra_data.values"),
        internal_id_prefixes=[str(item) for item in _expect_list(internal_id[0], "internal_id.prefixes")],
        internal_ids=[str(item) for item in _expect_list(internal_id[1], "internal_id.values")],
        provider_ids=[str(item) for item in _expect_list(root["provider_id"], "provider_id")],
        entries=entries,
        key_mappings=key_mappings,
        provider_data=provider_data,
    )


def _decode_safe_serialized_string(value: str) -> str:
    try:
        return bytes.fromhex(value).decode("utf-8")
    except ValueError:
        return value


def _safe_serialized_type(catalog: Catalog, value: Any) -> dict[str, Any]:
    raw_value = _expect_list(value, "safe_serialized_type")
    assembly_index = int(raw_value[0])
    class_index = int(raw_value[1])
    raw_assembly_name = catalog.string_registry[assembly_index]
    raw_class_name = catalog.string_registry[class_index]
    return {
        "assembly_name": _decode_safe_serialized_string(raw_assembly_name),
        "class_name": _decode_safe_serialized_string(raw_class_name),
    }


def _group_options(catalog: Catalog, value: Any) -> dict[str, Any]:
    raw_value = _expect_list(value, "group_options")
    asset_load_mode = int(raw_value[5])
    return {
        "id": raw_value[0],
        "timeout": int(raw_value[1]),
        "chunked_transfer": bool(raw_value[2]),
        "redirect_limit": int(raw_value[3]),
        "retry_count": int(raw_value[4]),
        "asset_load_mode": ASSET_LOAD_MODE_NAMES.get(asset_load_mode, "<unknown>"),
        "use_crc_for_cached_bundles": bool(raw_value[6]),
        "use_uwr_for_local_bundles": bool(raw_value[7]),
        "clear_other_cached_versions_when_loaded": bool(raw_value[8]),
        "stream_helper_type": _safe_serialized_type(catalog, raw_value[9]),
        "unload_all_loaded_objects": bool(raw_value[10]),
    }


def _asset_bundle_request_options_value(catalog: Catalog, value: Any) -> dict[str, Any]:
    raw_value = _expect_list(value, "asset_bundle_request_options")
    bundle_sub_id_index = int(raw_value[4])
    group_options_index = int(raw_value[5])
    return {
        "hash": raw_value[0],
        "crc": int(raw_value[1]),
        "bundle_name": raw_value[2],
        "bundle_size": int(raw_value[3]),
        "bundle_sub_id": catalog.string_registry[bundle_sub_id_index],
        "group_options": _group_options(catalog, catalog.group_options_registry[group_options_index]),
    }


def _extra_data_value(catalog: Catalog, index: int) -> dict[str, Any] | Any:
    extra_data_type = catalog.type_names[catalog.extra_type_indices[index]]
    raw_value = catalog.extra_values[index]
    if extra_data_type.startswith("UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions "):
        return _asset_bundle_request_options_value(catalog, raw_value)
    return raw_value


def _dependency_key(catalog: Catalog, entry: Entry) -> Any | None:
    if entry.dependency_index < 0:
        return None
    return catalog.key_mappings[entry.dependency_index].key_value


def _dependency_bundles(catalog: Catalog, entry: Entry) -> list[str]:
    if entry.dependency_index < 0:
        return []

    dependency_mapping = catalog.key_mappings[entry.dependency_index]
    bundles: list[str] = []
    for location_index in dependency_mapping.location_indices:
        dependency_entry = catalog.entries[location_index]
        provider_id = catalog.provider_ids[dependency_entry.provider_id_index]
        if provider_id != ASSET_BUNDLE_PROVIDER_ID:
            continue
        bundles.append(catalog.key_mappings[dependency_entry.primary_key_index].key_value)

    if bundles:
        return list(dict.fromkeys(bundles))

    dependency_key = dependency_mapping.key_value
    return [dependency_key] if isinstance(dependency_key, str) else []


def _asset_bundle_request_options(catalog: Catalog, entry: Entry) -> dict[str, Any]:
    if entry.extra_data_index < 0:
        raise ValueError("OctoAssetBundleProvider entry must have extra_data")
    extra_data = _extra_data_value(catalog, entry.extra_data_index)
    return _expect_dict(extra_data, "asset_bundle.extra_data")


def _build_asset_bundle_provider_entry(catalog: Catalog, entry: Entry) -> dict[str, Any]:
    return {
        "bundle_file": catalog.key_mappings[entry.primary_key_index].key_value,
        "load_path": catalog.internal_ids[entry.internal_id_index],
        "request_options": _asset_bundle_request_options(catalog, entry),
    }


def _build_bundled_asset_provider_entry(catalog: Catalog, entry: Entry) -> dict[str, Any]:
    return {
        "asset_path": catalog.key_mappings[entry.primary_key_index].key_value,
        "asset_type": catalog.type_names[entry.resource_type_index].split(" (", 1)[0],
        "dependency_bundle": _dependency_bundles(catalog, entry),
    }


def build_parsed_catalog(catalog: Catalog) -> dict[str, list[dict[str, Any]]]:
    grouped_entries: dict[str, list[dict[str, Any]]] = {
        "asset_bundle": [],
        "bundled_asset": [],
    }

    for entry in catalog.entries:
        provider_id = catalog.provider_ids[entry.provider_id_index]
        if provider_id == ASSET_BUNDLE_PROVIDER_ID:
            grouped_entries["asset_bundle"].append(_build_asset_bundle_provider_entry(catalog, entry))
            continue
        if provider_id == BUNDLED_ASSET_PROVIDER_ID:
            grouped_entries["bundled_asset"].append(_build_bundled_asset_provider_entry(catalog, entry))
            continue
        raise ValueError(f"Unknown provider id: {provider_id}")

    return grouped_entries


def _bundle_group_index(catalog: Catalog, entry: Entry) -> int:
    if entry.extra_data_index < 0:
        return -1
    extra_data = _expect_list(catalog.extra_values[entry.extra_data_index], "asset_bundle_request_options")
    if len(extra_data) <= 5 or not isinstance(extra_data[5], int):
        return -1
    return extra_data[5]


def _bundle_helper_class(asset_bundle: dict[str, Any]) -> str | None:
    request_options = _expect_dict(asset_bundle["request_options"], "asset_bundle.request_options")
    group_options = _expect_dict(request_options["group_options"], "asset_bundle.group_options")
    stream_helper_type = _expect_dict(group_options["stream_helper_type"], "asset_bundle.stream_helper_type")
    class_name = stream_helper_type.get("class_name")
    return class_name if isinstance(class_name, str) else None


def _bundle_sub_id(asset_bundle: dict[str, Any]) -> str | None:
    request_options = _expect_dict(asset_bundle["request_options"], "asset_bundle.request_options")
    bundle_sub_id = request_options.get("bundle_sub_id")
    return bundle_sub_id if isinstance(bundle_sub_id, str) else None


def extract_bundle_records(catalog: Catalog) -> list[BundleRecord]:
    parsed_catalog = build_parsed_catalog(catalog)
    asset_bundle_entries = [
        (entry_index, entry)
        for entry_index, entry in enumerate(catalog.entries)
        if catalog.provider_ids[entry.provider_id_index] == ASSET_BUNDLE_PROVIDER_ID
    ]
    parsed_asset_bundles = parsed_catalog["asset_bundle"]
    if len(asset_bundle_entries) != len(parsed_asset_bundles):
        raise ValueError("asset_bundle entry count mismatch")

    records: list[BundleRecord] = []
    for (entry_index, entry), asset_bundle in zip(asset_bundle_entries, parsed_asset_bundles, strict=True):
        internal_path = asset_bundle["load_path"]
        if not isinstance(internal_path, str) or ".bundle" not in internal_path:
            continue

        request_options = _expect_dict(asset_bundle["request_options"], "asset_bundle.request_options")
        bundle_name = request_options["bundle_name"]
        if not isinstance(bundle_name, str):
            raise TypeError("asset_bundle.request_options.bundle_name must be a str")

        records.append(
            BundleRecord(
                entry_index=entry_index,
                internal_path=internal_path,
                bundle_name=bundle_name,
                bundle_sub_id=_bundle_sub_id(asset_bundle),
                group_index=_bundle_group_index(catalog, entry),
                provider_id=catalog.provider_ids[entry.provider_id_index],
                helper_class=_bundle_helper_class(asset_bundle),
            )
        )
    return records


def load_catalog_records(
    root: Path = Path("UnityDataAssetPack/assets/aa"),
) -> list[BundleRecord]:
    root = root.resolve()
    catalog = parse_catalog(decrypt_catalog_file(root / "catalog.bin"))
    return extract_bundle_records(catalog)
