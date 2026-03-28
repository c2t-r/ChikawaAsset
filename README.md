# ChikawaAsset

edit `main.py` to change the output directory and catalog path

```py
from octo import AssetPack


out_dir = output
catalog_path = "path/to/your/catalog.bin"
bundle_path = "path/to/your/bundle.bundle"

pack = AssetPack(catalog_path)
bundle = pack.load(bundle_path)

with open("decrypted.bundle", "wb") as f:
    f.write(bundle.decrypted)
```
