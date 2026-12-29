"""Check every locked glib crate after retiring the 0.18.5 backport."""

import re
import tomllib
from pathlib import Path

with Path("Cargo.lock").open("rb") as file:
    packages = tomllib.load(file)["package"]

crates = [p for p in packages if p["name"] == "glib"]
if not crates:
    raise SystemExit("Missing glib dependency. Review the Linux desktop dependency graph.")

for crate in crates:
    version = crate["version"]
    # The old workspace patch required glib 0.20+ before removal.
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or tuple(map(int, version.split("."))) < (0, 20, 0):
        raise SystemExit(f"Unexpected glib version {version}. Require stable glib 0.20 or later.")
    if (crate.get("source") != "registry+https://github.com/rust-lang/crates.io-index"
            or not re.fullmatch(r"[0-9a-f]{64}", crate.get("checksum", ""))):
        raise SystemExit(f"Require a checksummed crates.io source for glib {version}.")
    print(f"Locked crates.io glib {version}")
