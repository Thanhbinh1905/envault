#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

package=${1:-all}
case $package in
  envault | envault-gui | all) ;;
  *) echo 'usage: package.sh [all|envault|envault-gui]' >&2 && exit 2 ;;
esac

build_archive() {
  name=$1
  shift
  cargo build --release --locked --package "$name"
  mkdir -p dist
  tar -czf "dist/$name-x86_64-linux.tar.gz" --owner=0 --group=0 \
    -C "${CARGO_TARGET_DIR:-$PWD/target}/release" "$name" "$@"
  (cd dist && sha256sum "$name-x86_64-linux.tar.gz" >"$name-x86_64-linux.tar.gz.sha256")
}

if [ "$package" = envault ]; then
  build_archive envault -C "$PWD/skills/envault" SKILL.md
  exit
fi
if [ "$package" = envault-gui ]; then
  id=io.github.thanhbinh1905.envault
  build_archive envault-gui -C "$PWD/crates/envault-gui/data" "$id.desktop" "$id.png" "$id.json" -C "$PWD" extension
  exit
fi

build_archive envault -C "$PWD/skills/envault" SKILL.md
id=io.github.thanhbinh1905.envault
build_archive envault-gui -C "$PWD/crates/envault-gui/data" "$id.desktop" "$id.png" "$id.json" -C "$PWD" extension
version=$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version')
root=$PWD/dist/deb
rm -rf "$root"
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/applications" \
  "$root/usr/share/icons/hicolor/256x256/apps" "$root/usr/share/envault"
install -m 0755 "${CARGO_TARGET_DIR:-$PWD/target}/release/envault" "$root/usr/bin/envault"
install -m 0755 "${CARGO_TARGET_DIR:-$PWD/target}/release/envault-gui" "$root/usr/bin/envault-gui"
install -m 0644 "crates/envault-gui/data/$id.desktop" "$root/usr/share/applications/$id.desktop"
install -m 0644 "crates/envault-gui/data/$id.png" "$root/usr/share/icons/hicolor/256x256/apps/$id.png"
# Google Chrome and Chromium each read their own folder.
for hosts in "$root/etc/opt/chrome/native-messaging-hosts" "$root/etc/chromium/native-messaging-hosts"; do
  install -D -m 0644 "crates/envault-gui/data/$id.json" "$hosts/$id.json"
done
install -D -m 0644 -t "$root/usr/share/envault/extension" extension/*
install -m 0755 install.sh "$root/usr/share/envault/install.sh"
install -m 0644 skills/envault/SKILL.md "$root/usr/share/envault/SKILL.md"
cat >"$root/DEBIAN/control" <<CONTROL
Package: envault
Version: $version
Section: utils
Priority: optional
Architecture: amd64
Depends: libc6 (>= 2.39), git, curl, zenity, pinentry-gnome3, libgtk-4-1 (>= 4.14), libadwaita-1-0 (>= 1.5)
Maintainer: envault maintainers
Description: encrypted secret vault and desktop app
 Store secrets in an encrypted vault and approve their use by commands.
CONTROL
cat >"$root/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if find /home /root -path '*/.local/bin/envault' -type f -print -quit 2>/dev/null | grep -q .; then
  echo 'An older script install may take precedence over this package. As the account that installed it, run sh /usr/share/envault/install.sh --remove so the packaged commands can take precedence.' >&2
  echo 'Then sign in through the app, or run envault import, envault set, or envault restore to set up the daemon again.' >&2
fi
exit 0
POSTINST
chmod 0755 "$root/DEBIAN/postinst"
dpkg-deb --build --root-owner-group "$root" dist/envault.deb
