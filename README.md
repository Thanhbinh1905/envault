<p align="center">
  <img src="assets/brand/envault-logo.png" alt="envault logo" width="96">
</p>

<h1 align="center">envault</h1>

<p align="center">
  One place for every secret, for you and your agents.<br>
  You decide when they can use each secret.
</p>

Your secrets live in a local encrypted vault. [The vision](VISION.md) is to keep that vault and add one synced vault per server you run.

## Known limits

envault prevents accidents. It does not stop a hostile program that runs as your user.

- A command that you allow gets the real values and can store or send them.
- `run` masks values as `***` only when its output goes to a pipe or a file. It misses encoded values and those shorter than 8 characters.
- A login that the browser extension fills can be read by the page and by any program that controls the browser.
- Enter means Allow, so a request that opens while you type can be allowed by accident.
- If you forget the master password, the vault cannot be opened.

## Install

You need an x86_64 Linux desktop with systemd. On Ubuntu 24.04 or newer, install the `.deb` package for the core program and app. The app needs GTK 4.14 and libadwaita 1.5, included in Ubuntu 24.04:

Download `envault.deb` from the [latest release](https://github.com/Thanhbinh1905/envault/releases/latest), then install it:

```sh
sudo apt install ./envault.deb
```

To install on another supported Linux desktop, use the script. It requires `curl`. On Ubuntu, install `curl` first:

```sh
sudo apt install curl
curl -fsSL https://raw.githubusercontent.com/Thanhbinh1905/envault/main/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

The script installs the app by default. To install or update without the app, run:

```sh
curl -fsSL https://raw.githubusercontent.com/Thanhbinh1905/envault/main/install.sh | sh -s -- --headless
```

To remove a script install and keep the vault, run:

```sh
curl -fsSL https://raw.githubusercontent.com/Thanhbinh1905/envault/main/install.sh | sh -s -- --remove
```

To update an app install, run the default `curl` command above again. After removal, sign in through the app or run `envault import`, `envault set`, or `envault restore` to set up the daemon again. See [what the installer changes](docs/reference.md#what-the-installer-does).

## First run

Open envault from your applications menu. Create a vault on this computer, connect to [your server](docs/server.md), or restore an encrypted backup. After setup, add a secret, [import from Bitwarden](docs/reference.md#import-from-bitwarden) or import a `.env` file. The app leaves the original `.env` file unchanged and doesn't create an `envault.toml`. You can import another file or change whether envault starts at login in Settings.

On a machine without the app, use the CLI:

```sh
mkdir ~/envault-demo && cd ~/envault-demo
echo 'DEMO_KEY=not-a-real-key' > .env
envault import .env
envault run -- sh -c 'echo "The key is $DEMO_KEY"' | cat
```

`import` asks you to choose a master password and stores the key. It also writes `envault.toml`, which names the secrets of this folder without their values, so you can delete `.env`.

`run` asks for your approval, then prints `The key is ***`.

To add a key later, run `envault set envault-demo/OTHER_KEY` and add that name to `envault.toml`.

## Ask modes

Each secret has a mode that says when `run` needs your approval:

| Mode | envault asks |
|---|---|
| `always` (default) | On every run |
| `once` | On the first run, then not again until the vault locks |
| `never` | Not at all |
| `blocked` | No command gets it, and `list` hides it |

To change it, run `envault mode envault-demo/DEMO_KEY once`. In every mode, `run` also needs the master password when the vault is locked, for example after a logout.

## App

The app shows your secrets in a window and adds a tray icon. It needs GTK 4.14 and libadwaita 1.5, which Ubuntu 24.04 has.

The `.deb` installs the app and adds envault to your applications menu. For a script install, the app is included by default.

Open envault from your applications menu, or run `envault-gui`.

<p align="center">
  <img src="assets/screenshots/app.png" alt="The envault window with a tree of secrets and their ask modes" width="720">
</p>

## Fill logins in Chromium

The extension fills a [login](docs/reference.md#items) into an `https` page after you allow it in an envault window. It holds nothing itself. It needs the app, and Chromium or Google Chrome 127 or newer. A Snap or Flatpak browser cannot start the app.

Load it once:

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Choose **Load unpacked** and pick `/usr/share/envault/extension` from the `.deb`, or `~/.local/share/envault-extension` from a script install. In the file chooser, Ctrl+L lets you type the path.
3. Pin **envault** from the extensions menu of the toolbar.

To fill a page:

1. Give a login the site's address as its website in the app.
2. On the sign-in page, click the envault icon or press Alt+Shift+L.
3. In the envault window, pick the login and choose **Allow**. A locked vault asks for the master password first.

<p align="center">
  <img src="assets/screenshots/fill-window.png" alt="The envault window that asks which login to fill, with the vault of each" width="480">
</p>

## Agents

Agents use `envault axi run`, which follows the same ask modes. The script installer installs the [skill](skills/envault/SKILL.md) for Claude Code and Codex. In the app, you can install the skill during setup or later in Settings.

Instead of the skill, you can use a session hook. It tells Claude Code, Codex and OpenCode the secret names of the folder when a session starts:

```sh
envault axi setup
```

In Codex, then run `/hooks` and trust the hook. To remove the hooks, delete the `envault axi` entry from `~/.claude/settings.json` and `~/.codex/hooks.json`, and the file `~/.config/opencode/plugins/envault.js`.

## Documentation

- [Run an envault server](docs/server.md): deploy the sync server on your own VM
- [Server API](docs/server-api.md): pairing, computer management, and the Git remote
- [Reference](docs/reference.md): all commands, exit codes and settings
- [Architecture](docs/architecture.md): how envault works, and [how to build it](docs/architecture.md#build-from-source)
- [Vision](VISION.md): what envault will and will not become
