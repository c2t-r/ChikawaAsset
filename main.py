from pathlib import Path

from octo import AssetPack


def main() -> None:
    out_dir = Path("out")

    target_env = "Android"

    pack = AssetPack(Path("UnityDataAssetPack/assets/aa"))
    for dir in (pack.root / target_env).iterdir():
        for f in (pack.root / target_env / dir.name).glob("*.bundle"):
            print(f"Processing {f.name}")

            bundle = pack.load(f)

            out = out_dir / dir.name / f.name
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(bundle.decrypted)


if __name__ == "__main__":
    main()
