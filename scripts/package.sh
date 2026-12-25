#!/bin/sh
# Builds the release files of a package into dist/: the archive that install.sh downloads and its
# checksum. Usage: package.sh [envault|envault-gui]
set -eu
cd "$(dirname "$0")/.."

package=${1:-envault}
case $package in
  envault) set -- -C "$PWD/skills/envault" SKILL.md ;;
  envault-gui)
    id=io.github.thanhbinh1905.envault
    set -- -C "$PWD/crates/envault-gui/data" "$id.desktop" "$id.png"
    ;;
  *) echo 'usage: package.sh [envault|envault-gui]' >&2 && exit 2 ;;
esac

archive=$package-x86_64-linux.tar.gz
cargo build --release --locked --package "$package"
mkdir -p dist
tar -czf "dist/$archive" --owner=0 --group=0 \
  -C "${CARGO_TARGET_DIR:-$PWD/target}/release" "$package" "$@"
cd dist
sha256sum "$archive" >"$archive.sha256"
