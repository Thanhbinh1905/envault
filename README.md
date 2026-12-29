<p align="center">
  <img src="assets/brand/envault-logo.png" alt="envault logo" width="96">
</p>

<h1 align="center">envault</h1>

<p align="center">
  One encrypted vault for every secret, for you and your agents.<br>
  You decide when they can use each secret.
</p>

## Known limits

envault prevents accidents. It does not stop a hostile program that runs as your user.

- A command that you allow gets the real values and can store or send them.
- `run` masks values as `***` only when its output goes to a pipe or a file. It misses encoded values and those shorter than 8 characters.
- Enter means Allow, so a request that opens while you type can be allowed by accident.
- If you forget the master password, the vault cannot be opened.

## Install

You need an x86_64 Linux desktop with systemd. On Ubuntu:

```sh
sudo apt install curl zenity pinentry-gnome3
curl -fsSL https://raw.githubusercontent.com/Thanhbinh1905/envault/main/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

To update, run the `curl` line again. The reference lists [what the installer changes](docs/reference.md#what-the-installer-does).

## First run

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

To change it, run `envault mode envault-demo/DEMO_KEY once`. In every mode, `run` also needs the master password when the vault is locked, for example after a logout.

## App

The app shows your secrets in a window and adds a tray icon. It needs GTK 4.14 and libadwaita 1.5, which Ubuntu 24.04 has:

```sh
sudo apt install libgtk-4-1 libadwaita-1-0
curl -fsSL https://raw.githubusercontent.com/Thanhbinh1905/envault/main/install.sh | sh -s -- --gui
```

Open envault from your applications menu, or run `envault-gui`.

<p align="center">
  <img src="assets/screenshots/app.png" alt="The envault window with a tree of secrets and their ask modes" width="720">
</p>

## Agents

Agents use `envault axi run`, which follows the same ask modes. If you use Claude Code or Codex, the installer adds a [skill](skills/envault/SKILL.md) that teaches them this.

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
