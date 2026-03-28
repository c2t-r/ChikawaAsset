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
class RawCatalog:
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
class StreamHelperType:
    assembly_name: str
    class_name: str


@dataclass(frozen=True)
class GroupOptions:
    id: str
    timeout: int
    chunked_transfer: bool
    redirect_limit: int
    retry_count: int
    asset_load_mode: str
    use_crc_for_cached_bundles: bool
    use_uwr_for_local_bundles: bool
    clear_other_cached_versions_when_loaded: bool
    stream_helper_type: StreamHelperType
    unload_all_loaded_objects: bool


@dataclass(frozen=True)
class AssetBundleRequestOptions:
    hash: str
    crc: int
    bundle_name: str
    bundle_size: int
    bundle_sub_id: str
    group_options: GroupOptions


@dataclass(frozen=True)
class AssetBundle:
    bundle_file: str
    load_path: str
    request_options: AssetBundleRequestOptions


@dataclass(frozen=True)
class BundledAsset:
    asset_path: str
    asset_type: str
    dependency_bundle: list[str]


@dataclass(frozen=True)
class Catalog:
    asset_bundle: list[AssetBundle]
    bundled_asset: list[BundledAsset]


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


def parse_catalog(data: bytes) -> RawCatalog:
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

    return RawCatalog(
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


def _safe_serialized_type(catalog: RawCatalog, value: Any) -> StreamHelperType:
    raw_value = _expect_list(value, "safe_serialized_type")
    assembly_index = int(raw_value[0])
    class_index = int(raw_value[1])
    raw_assembly_name = catalog.string_registry[assembly_index]
    raw_class_name = catalog.string_registry[class_index]
    return StreamHelperType(
        assembly_name=_decode_safe_serialized_string(raw_assembly_name),
        class_name=_decode_safe_serialized_string(raw_class_name),
    )


def _group_options(catalog: RawCatalog, value: Any) -> GroupOptions:
    raw_value = _expect_list(value, "group_options")
    asset_load_mode = int(raw_value[5])
    return GroupOptions(
        id=raw_value[0],
        timeout=int(raw_value[1]),
        chunked_transfer=bool(raw_value[2]),
        redirect_limit=int(raw_value[3]),
        retry_count=int(raw_value[4]),
        asset_load_mode=ASSET_LOAD_MODE_NAMES.get(asset_load_mode, "<unknown>"),
        use_crc_for_cached_bundles=bool(raw_value[6]),
        use_uwr_for_local_bundles=bool(raw_value[7]),
        clear_other_cached_versions_when_loaded=bool(raw_value[8]),
        stream_helper_type=_safe_serialized_type(catalog, raw_value[9]),
        unload_all_loaded_objects=bool(raw_value[10]),
    )


def _asset_bundle_request_options_value(catalog: RawCatalog, value: Any) -> AssetBundleRequestOptions:
    raw_value = _expect_list(value, "asset_bundle_request_options")
    bundle_sub_id_index = int(raw_value[4])
    group_options_index = int(raw_value[5])
    return AssetBundleRequestOptions(
        hash=raw_value[0],
        crc=int(raw_value[1]),
        bundle_name=raw_value[2],
        bundle_size=int(raw_value[3]),
        bundle_sub_id=catalog.string_registry[bundle_sub_id_index],
        group_options=_group_options(catalog, catalog.group_options_registry[group_options_index]),
    )


def _extra_data_value(catalog: RawCatalog, index: int) -> AssetBundleRequestOptions | Any:
    extra_data_type = catalog.type_names[catalog.extra_type_indices[index]]
    raw_value = catalog.extra_values[index]
    if extra_data_type.startswith("UnityEngine.ResourceManagement.ResourceProviders.AssetBundleRequestOptions "):
        return _asset_bundle_request_options_value(catalog, raw_value)
    return raw_value


def _dependency_key(catalog: RawCatalog, entry: Entry) -> Any | None:
    if entry.dependency_index < 0:
        return None
    return catalog.key_mappings[entry.dependency_index].key_value


def _dependency_bundles(catalog: RawCatalog, entry: Entry) -> list[str]:
    if entry.dependency_index < 0:
        return []

    dependency_mapping = catalog.key_mappings[entry.dependency_index]
    bundles: list[str] = []
    for location_index in dependency_mapping.location_indices:
        dependency_entry = catalog.entries[location_index]
        provider_id = catalog.provider_ids[dependency_entry.provider_id_index]
        if provider_id != "AddressableOcto.ResourceManagement.ResourceProviders.OctoAssetBundleProvider":
            continue
        bundles.append(catalog.key_mappings[dependency_entry.primary_key_index].key_value)

    if bundles:
        return list(dict.fromkeys(bundles))

    dependency_key = dependency_mapping.key_value
    return [dependency_key] if isinstance(dependency_key, str) else []


def _asset_bundle_request_options(catalog: RawCatalog, entry: Entry) -> AssetBundleRequestOptions:
    if entry.extra_data_index < 0:
        raise ValueError("OctoAssetBundleProvider entry must have extra_data")
    extra_data = _extra_data_value(catalog, entry.extra_data_index)
    if not isinstance(extra_data, AssetBundleRequestOptions):
        raise TypeError(f"expected AssetBundleRequestOptions, got {type(extra_data).__name__}")
    return extra_data


def _build_asset_bundle_provider_entry(catalog: RawCatalog, entry: Entry) -> AssetBundle:
    return AssetBundle(
        bundle_file=catalog.key_mappings[entry.primary_key_index].key_value,
        load_path=catalog.internal_ids[entry.internal_id_index],
        request_options=_asset_bundle_request_options(catalog, entry),
    )


def _build_bundled_asset_provider_entry(catalog: RawCatalog, entry: Entry) -> BundledAsset:
    return BundledAsset(
        asset_path=catalog.key_mappings[entry.primary_key_index].key_value,
        asset_type=catalog.type_names[entry.resource_type_index].split(" (", 1)[0],
        dependency_bundle=_dependency_bundles(catalog, entry),
    )


def resolve_catalog(catalog: RawCatalog) -> Catalog:
    grouped_entries: Catalog = Catalog(
        asset_bundle=[],
        bundled_asset=[],
    )

    for entry in catalog.entries:
        provider_id = catalog.provider_ids[entry.provider_id_index]
        match provider_id:
            case "AddressableOcto.ResourceManagement.ResourceProviders.OctoAssetBundleProvider":
                grouped_entries.asset_bundle.append(_build_asset_bundle_provider_entry(catalog, entry))
            case "AddressableOcto.ResourceManagement.ResourceProviders.OctoBundledAssetProvider":
                grouped_entries.bundled_asset.append(_build_bundled_asset_provider_entry(catalog, entry))
            case _:
                raise ValueError(f"Unknown provider id: {provider_id}")

    return grouped_entries


def load_catalog_records(root: Path = Path("UnityDataAssetPack/assets/aa")) -> Catalog:
    decrypted = decrypt_catalog_file(root / "catalog.bin")
    catalog = parse_catalog(decrypted)
    return resolve_catalog(catalog)
