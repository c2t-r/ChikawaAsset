from pathlib import Path

from octo import AssetPack


def main() -> None:
    out_dir = Path("output")
    catalog_path = "input/catalog.bin"

    pack = AssetPack(catalog_path)
    for dir in Path("input").iterdir():
        for f in dir.rglob("*.bundle"):
            print(f"Processing {f.name}")

            try:
                bundle = pack.load(f)
            except Exception as e:
                print(f"Error loading {f.name}: {e}")
                continue

            out = out_dir / dir.name / f.name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(bundle.decrypted)


if __name__ == "__main__":
    main()
