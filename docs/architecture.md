# Architecture

The core of envault is one binary with two roles. The command that you type is the client. `envault _daemon` is the daemon, which holds the open vault. Only the daemon reads and writes the vault; `status` checks that the file exists when no daemon is installed. The app, `envault-gui`, is a separate package and another client.

```text
terminal or agent
  envault run -- ./deploy.sh
       |  Unix socket: request, folder descriptor
       v
  daemon (systemd user service) ---- zenity, pinentry, pkcheck
       |                       \
       |  values                ---- ~/.local/share/envault/vault.age
       v
  envault run starts ./deploy.sh
```

## What happens in a run

1. The client opens the current folder, connects to the socket and sends the command, the `-s` entries and the folder's file descriptor.
2. Without `-s` the daemon reads `envault.toml` through the descriptor. A client in a sandbox can see the folder under another path, and this still finds the right file.
3. The daemon replaces each `<prefix>/*` with the names in the vault, except blocked ones, and checks the ask mode of each secret. If no secret needs an answer, it sends the values.
4. Otherwise it stores a request and opens one dialog with `zenity`. The client prints that it waits.
5. After Allow, a locked vault needs the master password, which the daemon asks for with `pinentry`. With a `<prefix>/*` entry, `pinentry` comes before the dialog, because a locked vault hides the names.
6. The daemon sends the values to every client that waits for this request.
7. The client starts the command with the values in its environment, forwards signals, masks piped output and returns the exit code. The daemon never starts the command.

A request belongs to one folder, command and list of entries, each a secret with its variable or a `<prefix>/*`. The same three join the open request instead of opening a second dialog.

An Allow covers pairs of secret and variable that the question listed. If a new secret matches `<prefix>/*` before the Allow is used, the daemon asks again.

| Time | Effect |
|---|---|
| 100 seconds | A waiting client exits 75. The request stays open |
| 10 minutes without an answer | The request ends and its dialog closes |
| 10 minutes after Deny | The same request can be asked again |
| 10 minutes after an Allow that no client received | The Allow ends. Until then it covers one run, unless `approve --revoke` names one of its secrets, or one of them is removed or gets another value or ask mode |

With `popup app`, the daemon starts `envault-gui --ask <id>` from its own folder instead of the dialogs. The popup is a client like the command: it reads the question with `Pending` and answers with `Unlock`, `Allow` or `Deny`. The daemon ignores its exit code, so a failure cannot allow a request. The popup ignores Enter for one second after it gets the focus, because that key can be meant for the window behind it.

| App popup | What the daemon does |
|---|---|
| Is not installed, or ends while the request waits | Opens the system dialogs |
| Shows no window within 10 seconds | Ends it and opens the system dialogs |
| The question does not fit on the screen | Opens the system dialogs, because the popup ends itself |
| The request ends, or is answered in a terminal | Ends it |

This choice is the file `popup` next to the vault, because the daemon needs it while the vault is locked. Changing it takes the master password.

If a dialog cannot open, the request keeps waiting for `envault approve` in a terminal.

With `approval password`, `pkcheck` replaces the `zenity` dialog. polkit asks for the Linux password, and envault gets only yes or no. If polkit cannot ask, the request is denied. The setting is inside the vault, so on a locked vault the popup of the app, or `zenity` and `pinentry`, comes first.

## A fill from the browser

The extension has no key and no value of its own. On a click it sends `{"url": ...}` to `envault-gui`, which Chromium starts as a native messaging host. That process shows the window, asks the daemon for `Logins` of the URL and, after Allow, sends `Fill` with the picked prefix. The daemon matches the host again, so a client cannot get a login for another site, and returns `USERNAME` and `PASSWORD` to that one request. The host writes them to the browser and exits. The extension puts them into the page only if the tab is still on that host.

The daemon keeps no state for a fill. It does not authenticate the window: any program of your user can send `Fill`, just as it can answer a `run` request, which the [known limits](../README.md#known-limits) cover.

## Processes and systemd

The installer writes `envault.socket` and `envault.service` to `~/.config/systemd/user` and enables the socket. If the socket is not enabled, the first `import`, `set` or `restore` does the same. systemd listens on the socket and starts the daemon at the first connection. Clients never start it.

The service is `PartOf=graphical-session.target`. A logout stops the daemon, which locks the vault and ends all requests and approvals.

The socket path comes from the home folder in the user database, not from `HOME` or `XDG_RUNTIME_DIR`, because sandboxes replace those variables. `ENVAULT_SOCKET` overrides it.

Each connection carries one request. A message is two 32-bit lengths, a JSON document and an optional attachment, which `backup` and `restore` use for the vault file. Client and daemon each refuse a peer with another user ID.

## The vault

`vault.age` is a JSON document encrypted with the master password in the [age](https://age-encryption.org) format. Its file mode is 0600. Format 2 keeps settings and secrets, with fields for item records, password reprompts, and named server vaults. The local vault can store server vault passwords inside its encrypted file.

The first unlock of a format 1 vault keeps the original as `vault.age.before-format-2-<date>.age` and replaces the active file with format 2. Existing values, ask modes, and settings carry over. Restoring a format 1 backup copies its bytes unchanged; the first unlock converts that copy.

Each change derives the encryption key with scrypt at work factor 2^18, which takes about half a second on a recent laptop. Up to 0.3.0, `age` timed the machine and chose the factor for each write, often 2^19 or 2^20. Such a vault still opens, at its old speed, and its next change uses 2^18. `restore` copies the backup as it is, with its factor. This is a trade of strength for speed: guessing the password of a stolen vault file is 4 times cheaper than at 2^20, so choose a strong master password.

| State | Meaning |
|---|---|
| `none` | There is no vault file |
| `locked` | The file exists. The daemon holds no password and no value |
| `unlocked` | The daemon holds the password and the values in memory |

Each write goes to a temporary file, which is synced and renamed over the vault. The daemon changes its memory only after that, so a failed write leaves both unchanged. If the file on disk differs from the daemon's last read or write, the daemon locks and does not write.

Approvals are kept only in memory, next to the open vault. Every way to lock the vault ends them.

## The app

The app never opens the vault file. While you are signed in, it keeps the master password in memory and sends it with the requests that need it. At sign-out it drops the password and every value except an unsaved edit.

Every 2 seconds it asks for `Status`, which returns the time of `gui-sign-out` and does not restart the time of `auto-lock`. A key, click, scroll or pointer movement in the window restarts the time of `gui-sign-out`.

At its start the app asks the desktop portal whether the desktop is dark. It asks before it blocks inspection: the portal refuses a process that it cannot inspect, but remembers one that it accepted before. If the portal does not know, the app starts itself again with `ADW_DISABLE_PORTAL`, because only then does libadwaita read GSettings.

The choice of Appearance is the file `appearance` next to the vault. Only the app reads and writes it, without the master password, and the popup needs it while the vault is locked.

## Protection against leaks

- Both roles and the app disable core dumps and block inspection by other processes of the user (`PR_SET_DUMPABLE`).
- Memory that holds passwords or values is wiped when it is released. The environment of the started command is outside envault's control.
- To give a value to a command, the daemon needs an approval unless the ask mode is `never`. To show, replace or delete a value, it needs the master password again, even on an unlocked vault.

The known limits in the [README](../README.md) say what this does not cover.

## Source files

These files are in `crates/envault/src`:

| Files | Content |
|---|---|
| `cli.rs`, `client.rs` | Commands, terminal prompts and the connection to the daemon |
| `axi.rs` | The commands for agents and their TOON output |
| `hooks.rs` | `envault axi setup`: the session-start hooks of agents |
| `child.rs`, `mask.rs` | The started command: environment, signals, exit code and masking |
| `daemon.rs`, `broker.rs` | Connections, the dialog sequence, and requests with their states |
| `vault.rs`, `seal.rs` | Secrets, settings and approvals, and the encryption |
| `vault/bitwarden.rs` | Reading a Bitwarden export and adding its items |
| `dialog.rs`, `layout.rs`, `polkit.rs` | The desktop tools and the text that they show |
| `popup.rs` | The choice of the popup, and starting that of the app |
| `manifest.rs`, `dotenv.rs` | `envault.toml` and `.env` files |
| `mapping.rs` | Entries of `envault.toml` and `-s`, and the variable of each secret |
| `ipc.rs`, `error.rs`, `files.rs`, `install.rs` | Messages, exit codes, file access and the systemd units |

The app is in `crates/envault-gui/src`. It uses the core as a library:

| Files | Content |
|---|---|
| `app.rs`, `sign_in.rs`, `tray.rs` | Signing in and out, and the tray icon |
| `window.rs`, `tree.rs`, `secret.rs`, `item.rs`, `settings.rs` | The list, the dialogs of a secret and of an item, and the settings |
| `bitwarden.rs` | Import from Bitwarden |
| `popup.rs` | The approval popup, which runs as its own process |
| `fill.rs` | The native messaging host of the browser extension in `extension/`, and its window |
| `daemon.rs`, `kit.rs` | Requests to the daemon, and shared widgets with the style in `data/` |

`tests/e2e.rs` runs the built binary with a socket from `systemd-socket-activate` and stand-ins for the desktop tools.

## Build from source

You need Rust 1.89 or newer and a C compiler. In a clone of the repository:

```sh
scripts/package.sh
ENVAULT_RELEASE_BASE="file://$PWD/dist" ./install.sh
```

The app also needs `libgtk-4-dev` and `libadwaita-1-dev`. The default `scripts/package.sh` command also needs `jq` and `dpkg-deb` to build the `.deb`. To build only the archives on a host without those tools, run `scripts/package.sh envault` and `scripts/package.sh envault-gui`.

## Releases

`scripts/package.sh` builds the core and app archives, their checksums, and `dist/envault.deb`. The `.deb` installs both programs, the app icon and menu entry, the script used to remove an older script install, and the agent skill under `/usr/share/envault`. CI installs it in a clean Ubuntu 24.04 container and checks script installs. `install.sh` installs the app by default, or only the core with `--headless`; `--remove` removes the script-installed files without touching the vault.

To publish a release, set `version` in `Cargo.toml` and merge it. When CI on `main` has passed, push the tag `v<version>` for that commit. The [release workflow](../.github/workflows/release.yml) builds the archives and publishes them.
