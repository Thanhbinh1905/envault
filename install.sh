#!/bin/sh
# Installs or updates envault for the current user. See README.md.
# shellcheck disable=SC2016 # Backticks and $PATH in messages are text.
set -eu

repo=Thanhbinh1905/envault
id=io.github.thanhbinh1905.envault

usage() {
  cat <<'USAGE'
Install, update or remove envault for the current user.

Usage: install.sh [--gui | --headless | --remove | --help]

  --gui       Install the app. This is the default.
  --headless  Install only the core program, without the app.
  --remove    Remove this script install and keep the vault.

Environment:
  ENVAULT_VERSION       A release such as v0.3.0. Default: the latest
  ENVAULT_RELEASE_BASE  Download the release files from this URL instead
USAGE
}

fail() {
  echo "envault installer: $*" >&2
  case ${archive:-} in
    envault-gui-*) echo 'Use --headless to install only the core.' >&2 ;;
  esac
  exit 1
}

download() {
  base=${ENVAULT_RELEASE_BASE:-}
  if [ -z "$base" ]; then
    base=https://github.com/$repo/releases
    case $version in
      latest) base=$base/latest/download ;;
      *) base=$base/download/$version ;;
    esac
  fi
  command -v curl >/dev/null 2>&1 || fail 'curl is not installed'
  for file in "$archive" "$archive.sha256"; do
    curl -fsSL "$base/$file" -o "$temp/$file" ||
      fail "cannot download the $version release. It does not exist, or the server cannot be reached."
  done
}

# Downloads the archive of the package $1 and unpacks it.
fetch() {
  archive=$1-x86_64-linux.tar.gz
  download
  (cd "$temp" && sha256sum --check --status "$archive.sha256") || fail 'the download is damaged'
  tar -xzf "$temp/$archive" -C "$temp" || fail 'cannot unpack the download'
}

fetch_gui() {
  fetch envault-gui
  "$temp/envault-gui" --version >/dev/null 2>"$temp/error" && return
  cat "$temp/error" >&2
  return 1
}

# Replaces the file $2 in one step, also while it runs.
place() {
  mkdir -p "$(dirname "$2")"
  cp "$1" "$2.new"
  mv -f "$2.new" "$2"
}

install_gui() {
  data=$HOME/.local/share
  restart_gui=
  if [ -n "$had_gui" ] && ! cmp -s "$temp/envault-gui" "$gui"; then restart_gui=yes; fi
  place "$temp/envault-gui" "$gui"
  place "$temp/$id.png" "$data/icons/hicolor/256x256/apps/$id.png"
  # An app of an earlier release has no browser extension.
  if [ -f "$temp/$id.json" ]; then
    sed "s|/usr/bin/envault-gui|$gui|" "$temp/$id.json" >"$temp/host"
    place "$temp/host" "$HOME/.config/google-chrome/NativeMessagingHosts/$id.json"
    place "$temp/host" "$HOME/.config/chromium/NativeMessagingHosts/$id.json"
    mkdir -p "$data/envault-extension"
    cp "$temp/extension/"* "$data/envault-extension/"
  fi
  # A running desktop reads new icons only when the theme folder itself changes.
  touch "$data/icons/hicolor"
  sed "s|^Exec=envault-gui|Exec=\"$gui\"|" "$temp/$id.desktop" >"$temp/open"
  place "$temp/open" "$data/applications/$id.desktop"
  # An update does not bring back an autostart entry that the User removed.
  if [ -z "$had_gui" ]; then
    sed 's|^Exec=.*|& --background|' "$temp/open" >"$temp/start"
    place "$temp/start" "$HOME/.config/autostart/$id.desktop"
  fi
  echo "Installed the app as $gui"
  if [ -n "$restart_gui" ]; then
    echo 'If the app is running, choose Quit from the envault tray menu, then reopen envault to finish the update.'
  fi
}

remove_extension() {
  rm -f "$HOME/.config/google-chrome/NativeMessagingHosts/$id.json" \
    "$HOME/.config/chromium/NativeMessagingHosts/$id.json"
  rm -rf "$HOME/.local/share/envault-extension"
}

install_skill() {
  mkdir -p "$1/envault"
  cp "$temp/SKILL.md" "$1/envault/SKILL.md"
  echo "Installed the agent skill in $1/envault"
}

remove_install() {
  systemctl --user stop envault.service >/dev/null 2>&1 || true
  systemctl --user disable --now envault.socket >/dev/null 2>&1 || true
  rm -f "$HOME/.config/systemd/user/envault.service" \
    "$HOME/.config/systemd/user/envault.socket" \
    "$HOME/.config/systemd/user/sockets.target.wants/envault.socket" \
    "$HOME/.local/bin/envault" "$HOME/.local/bin/envault-gui" \
    "$HOME/.local/share/applications/$id.desktop" \
    "$HOME/.local/share/icons/hicolor/256x256/apps/$id.png" \
    "$HOME/.config/autostart/$id.desktop" \
    "$HOME/.claude/skills/envault/SKILL.md" \
    "$HOME/.agents/skills/envault/SKILL.md"
  remove_extension
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  echo 'Removed the script install. The vault was kept.'
}

check_dialogs() {
  missing=
  command -v zenity >/dev/null 2>&1 || missing='zenity'
  case $(pinentry --version 2>/dev/null </dev/null || true) in
    '' | *pinentry-curses* | *pinentry-tty*) missing="$missing pinentry-gnome3" ;;
  esac
  [ -n "$missing" ] || return 0
  missing=${missing# }
  if command -v apt-get >/dev/null 2>&1; then
    how="sudo apt install $missing"
  elif command -v dnf >/dev/null 2>&1; then
    how="sudo dnf install $missing"
  else
    how="install $missing with your package manager"
  fi
  printf '\nThe dialogs of envault need more packages:\n  %s\n' "$how"
}

main() {
  case ${1:-} in
    '' | --gui | --headless) ;;
    --remove) remove_install && exit ;;
    --help) usage && exit ;;
    *) usage >&2 && exit 2 ;;
  esac
  [ "$(uname -s)" = Linux ] || fail 'envault runs only on Linux'
  [ "$(uname -m)" = x86_64 ] || fail 'releases are only for x86_64. Build from source, see README.md'
  version=${ENVAULT_VERSION:-latest}
  temp=$(mktemp -d)
  trap 'rm -rf "$temp"' EXIT

  gui=$HOME/.local/bin/envault-gui
  had_gui=
  if [ -e "$gui" ]; then had_gui=yes; fi
  install_app=
  fetch envault
  if [ "${1:-}" != --headless ]; then
    if fetch_gui; then
      archive=
      install_app=yes
    elif [ -n "$had_gui" ] || [ "${1:-}" = --gui ]; then
      archive=
      fail 'the app could not run. Use --headless to install only the core.'
    else
      archive=
      echo 'The app cannot run here, so only the core will be installed. Use --headless to choose this on later installs.'
    fi
  fi
  installed=$("$temp/envault" --version) || fail 'the program does not run on this system'

  program=$HOME/.local/bin/envault
  changed=yes
  if cmp -s "$temp/envault" "$program"; then changed=; fi
  place "$temp/envault" "$program"
  echo "Installed $installed as $program"

  if "$program" _install 2>/dev/null; then
    echo 'Started the systemd user socket envault.socket'
    if [ -n "$changed" ] && systemctl --user --quiet is-active envault.service; then
      systemctl --user restart envault.service
      echo 'Restarted the daemon, which locked the vault'
    fi
  else
    echo 'systemd did not start the socket. The first `envault import` in a desktop session does it.'
  fi

  if [ -z "$install_app" ]; then
    rm -f "$gui" "$HOME/.local/share/applications/$id.desktop" \
      "$HOME/.local/share/icons/hicolor/256x256/apps/$id.png" \
      "$HOME/.config/autostart/$id.desktop"
    remove_extension
  else
    install_gui
  fi
  if [ -d "$HOME/.claude" ]; then install_skill "$HOME/.claude/skills"; fi
  if [ -d "$HOME/.agents" ] || [ -d "$HOME/.codex" ]; then install_skill "$HOME/.agents/skills"; fi

  check_dialogs
  case :$PATH: in
    *":$HOME/.local/bin:"*) ;;
    *) printf '\n%s is not in PATH yet. For this terminal, run:\n  %s\n' "$HOME/.local/bin" \
      'export PATH="$HOME/.local/bin:$PATH"' ;;
  esac
}

main "$@"
