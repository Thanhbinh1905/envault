# Reference

The [README](../README.md) covers the installation and the first run.

## Commands

| Command | Effect | Asks for the password |
|---|---|---|
| `import <file> [--as <prefix>]` | Stores the values of a `.env` file and names them in `envault.toml`. The prefix is the folder's name by default | Only to replace a value |
| `import --from bitwarden [--to <vault> \| --local]` | Adds the items of a [Bitwarden export](#import-from-bitwarden), read from standard input | Yes |
| `run [-s <entry>]... -- <command>` | Runs a command with the secrets that `envault.toml` or `-s` names, after you allow it | In a dialog, if the vault is locked |
| `approve` | Answers the open requests in a terminal | If the vault is locked |
| `approve --list`, `approve --revoke <name>` | Prints the approvals in force with their secrets, or ends those that cover a secret | No |
| `set <name> [--stdin \| --generate]` | Stores a secret. In a terminal it asks for the prefix if the name has none. `--generate` makes up 32 letters and digits and does not print them | To create a vault or replace a value |
| `list [--all]` | Prints names and ask modes, never values. `--all` also prints the [blocked](#blocked-secrets) names | With `--all` |
| `item [<prefix>]` | Shows all [items](#items), or one | Yes |
| `item <prefix> [--type login\|ssh-key\|note] [--title <text>] [--site <URL>]...`, `item <prefix> --remove` | Saves or removes the record of an item | Yes |
| `status` | Prints daemon and vault state, and warns if an existing vault has no backup or its last backup is over 7 days old | No |
| `unlock`, `lock` | Opens the vaults, or wipes them from memory | `unlock` |
| `sync [<link or SSH address>]` | Lists the vaults and their states, or connects one server vault | To connect or unlock |
| `sync --refresh <vault>` | Checks one server vault now | If locked or the server vault password changed |
| `move <secret or prefix> <vault>`, `move <secret or prefix> --local` | Moves secrets to a server vault, or back to this computer | Yes |
| `show <name>` | Prints a value | Yes |
| `remove <name>` | Deletes a secret | Yes |
| `mode <name>... <never\|once\|always\|blocked>` | Stores when a command needs your approval to use the secret | Yes |
| `password` | Changes the master password | Yes |
| `config [<key> <value>]` | Shows the settings or changes `auto-lock`, `approval`, `gui-sign-out` or `popup`. `config --help` lists the values | To change |
| `backup <file>` | Copies the encrypted vault to a new file and records the backup time; reports if the file was written but its date could not be recorded | No |
| `restore <file>` | Replaces the vault and keeps the old one as a dated `vault.age.before-restore-*.age` file; reports if the restore status could not be recorded | That of the backup |

New master passwords need at least 12 characters. The published example `maple-river-copper` is refused; choose three unrelated words instead.

On a locked vault, these commands first ask for the password, except `run`, `approve --list`, `approve --revoke`, `status`, `lock`, `backup` and `restore`. Without a terminal they fail instead.

| Exit code | Meaning |
|---|---|
| 69 | The daemon cannot be reached |
| 75 | `run` got no answer in 100 seconds. The request stays open for 10 minutes; the same command joins it |
| 77 | Denied, or wrong password |
| 78 | The name, value, `envault.toml` or vault needs a fix, or the vault is locked |

Otherwise `run` returns the exit code of the command, 126 or 127 if it cannot start, and 128 plus the signal number if a signal ended it.

## Commands for agents

The commands above are for you. An agent uses its own, which follow the same approval rules:

| Command | Effect |
|---|---|
| `envault axi` | Prints the state of the daemon and the vault, and the secrets that `envault.toml` of the folder names |
| `envault axi list` | Prints names and ask modes, never values or blocked names |
| `envault axi run [-s <entry>]... -- <command>` | Works like `run`, and also masks the values in a terminal |
| `envault axi setup` | Adds the [session hook](../README.md#agents) for the agents that are installed. Run it again after envault moved, to repair the path |

They print [TOON](https://toonformat.dev) with the next step, never ask in the terminal and print their errors to standard output. The exit codes are the same, and 2 means wrong arguments.

`setup` prints each file that it changed. It follows `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `XDG_CONFIG_HOME`, and leaves your other hooks as they are. If a file has content that it cannot change, it changes none.

## Secret names

A name is `<prefix>/<NAME>`. The prefix can have several levels, as in `acme/prod/COOKIE`. The part after the last slash must be an environment variable name, so use underscores instead of hyphens: `acme/API_TOKEN`, not `acme/api-token`. A name without a prefix means `default/<NAME>`:

```console
$ envault set COOKIE
Prefix (Enter = default): acme/prod
Value of acme/prod/COOKIE:
Stored acme/prod/COOKIE.
```

`envault.toml` lists the secrets of a folder. An entry has one of three forms:

```toml
secrets = [
    "shop/STRIPE_KEY",           # $STRIPE_KEY, the part after the last /
    "SESSION=acme/prod/COOKIE",  # $SESSION
    "acme/stg/*",                # every secret directly in acme/stg, not in acme/stg/eu
]
```

`run -s` takes the same forms, can be repeated and works in any folder. It replaces the list of `envault.toml`. Quote the `*`, so that your shell does not expand it:

```sh
envault run -s COOKIE=acme/prod/COOKIE -s 'acme/stg/*' -- ./script.sh
```

Nothing runs if two secrets would set the same variable, or if a `*` matches no secret.

## Blocked secrets

No command can use a secret in the mode `blocked`. `run` refuses an entry that names it, and `<prefix>/*` leaves it out. `list` hides it unless you give `--all` and the master password. `show` and the app still give you its value. `envault mode <name> always` lets commands ask for it again.

## Items

An item is a record for a prefix that says what its secrets are together. The fields are ordinary secrets directly under the prefix:

| Type | Fields | New secrets start |
|---|---|---|
| `login` | `USERNAME`, `PASSWORD`, `TOTP` | `blocked` |
| `ssh-key` | `PRIVATE_KEY`, `PUBLIC_KEY`, `PASSPHRASE` | `always` |
| `note` | `NOTE` | `blocked` |

```console
$ envault item acme/shop --type login --title Shop --site https://shop.example.com
Master password:
Saved the item acme/shop.
$ envault set acme/shop/PASSWORD --generate
Stored acme/shop/PASSWORD with a generated value.
```

Making a prefix a login or a note also blocks the secrets that it already holds. `--site` can be repeated and replaces the stored sites; `--site ''` removes them. `item <prefix> --remove` keeps the secrets and their modes. In a server vault, the prefix starts with the vault's name, such as `home/acme/shop`.

## Server vaults

`envault sync 'https://vault.example.com/#<code>'` pairs this computer with a server. `--computer <name>` replaces the hostname as this computer's name. For a bare Git repository, use `envault sync ssh://git@example.com/vault.git`. SSH needs non-interactive authentication and a trusted host key. Both transports use `vault.age` on `main`.

The first computer to create a server vault names it and types its new password twice. The name has one part and cannot be `default`. For example, `envault set home/shop/API_TOKEN` writes to `home` if you connected that vault. The same name works in `run -s` and `envault.toml`. A connection cannot take over a name already used by local secrets or another vault. Changes to server secrets ask for this computer's master password, which needs at least 12 characters to connect.

The daemon checks each server at unlock, every three minutes while unlocked, and before writing to that vault. `run` and `list` do not wait for a server. After an unlock, `envault sync` waits up to five seconds for each server's first check, and shows a server that has not answered by then as `offline`. `backup` copies only the local vault; server history keeps earlier versions of server vaults. After you restore a backup on another computer, connect each server vault again with `envault sync <link or SSH address>`.

| `envault sync` state | Reads | Changes |
|---|---|---|
| `not connected` | Local vault | Saved locally |
| `current` | Latest checked version | Fetches, pushes, then updates the local copy |
| `offline` | Last accepted copy | Refused until the server can be reached |
| `removed` | Last accepted copy | Refused until this computer pairs again with a new link |
| `new password` | This vault closes | `envault sync --refresh <vault>` asks for the new password and saves it after opening the vault |
| `refused` | Last accepted copy, with a warning | Refused if the history was rewritten or the new file is damaged |

`envault move` renames what it moves: `shop/STRIPE_KEY` moved to `home` becomes `home/shop/STRIPE_KEY`, and `default/` is dropped. The [item](#items) record of a moved prefix moves with it. Update commands and `envault.toml` files that use the old name. If one still does, envault names the new one, unless the secret is blocked. Every server vault that the move reads or writes must be `current`. The move is refused if the new name exists with another value or ask mode, or is already another item, or if it would make a login or note out of secrets that commands can use.

Changes to different secrets can be retried after a concurrent push. If another computer changed the same secret, envault stops and asks you to check that value before retrying.

## Approval

A Deny holds for 10 minutes for the same folder, command and entries; `envault approve` can still allow it. An Allow that comes after the command stopped waiting covers its next run within 10 minutes, unless you end it with `envault approve --revoke` for one of its secrets.

Removing a secret or changing its value or ask mode also ends every approval that covers it.

An Allow covers the secrets that the question listed, each for its variable. A secret that you add to a prefix later is asked for again. So is a `once` secret in another variable.

The dialogs show the secrets, the folder and the command, in that order. `COOKIE <- acme/prod/COOKIE` means that the command gets this secret as `$COOKIE`. If these lines do not fit, a secret whose variable is the part after its last `/` appears by name only, and the heading says so. A command longer than 8 lines loses its middle, and the dialog says how many characters are hidden; `envault approve` prints all of it. Names and folder are never cut. If the short form still needs more than about 30 lines, no Allow dialog opens and the request waits for `envault approve`. The Linux password dialog holds about 18 lines and denies a longer request.

`envault config approval password` replaces the Allow button with the password of your Linux user, which polkit asks for and envault never sees. It prints a `sudo` command that installs the polkit policy; until you run it, every request is denied. If the vault is locked, you first get the button and the master password, because the setting is inside the vault. For an entry with `*`, the master password comes first, because a locked vault hides the names.

## App

The app lists secrets as a tree. It adds, shows, changes, and deletes them. It also copies names and values, changes ask modes, and updates settings and the master password.

The add button offers a secret, a login, an SSH key and a note. The last three are [items](#items): their screen holds the title, the fields and, for a login, the websites. **Open** on an item's row shows it, and the filter above the list shows All, Secret, Login, SSH key or Note. Changing a login's websites asks for the master password.

**Generate** fills a value, password or passphrase with 32 random letters and digits. With **Ask for the master password before showing or copying**, the app asks each time before it shows or copies the value. On an item's screen it covers every field. The app enforces this; `envault show` always asks.

Choose **Connect to my server** on the first screen, or **Connect** in Settings, and paste a pairing link or an SSH address. With a server vault, the tree starts with **This computer** and one entry per vault, **Store in** picks the vault of a new secret, and **Move to…** works like `envault move`. Each server vault has a settings page with its state, its computers (to add or remove them on an HTTPS server) and **Disconnect**, which deletes this computer's copy and keeps the vault on the server.

A click on a secret's name in the list, or Ctrl+C on its row, copies the name, such as `acme/API_TOKEN`. The app clears a copied value after 30 seconds, or when the app quits earlier, only if the clipboard still matches it. This covers Ctrl+C and Ctrl+X in a value's box. A selection there leaves the primary selection after 30 seconds. Emptying a filled field of an item and saving deletes that secret after the app asks.

Signing in takes the master password, also when the vault is unlocked. The app signs out when the vault or the screen locks, and after 15 minutes without use of its window. `envault config gui-sign-out` changes this time to 5 or 60 minutes, or to `lock` for no time limit. Signing out does not lock the vault, and an open window does not keep the vault from locking. If the vault locks while you edit a secret, the edit is still there after you sign in again.

Settings also let you back up and restore the vault. The page warns when no local backup exists or the last backup is over 7 days old, whether or not a server is connected.

The window and the popup are dark when your desktop is. To choose for yourself, set Appearance on the settings page to Light or Dark.

Closing the window leaves the tray icon, which can open the app, lock the vault or quit. GNOME shows tray icons only with the AppIndicator extension, which Ubuntu includes. Without a tray, closing the window quits the app.

`envault config popup app` replaces the `zenity` and `pinentry` dialogs with one popup of the app. It shows every secret with its variable, and the whole command, and ignores Enter during its first second. On a locked vault it also takes the master password. If the popup cannot open or does not fit on the screen, the system dialogs ask instead. With `approval password`, polkit still asks for your Linux password.

## Browser extension

The [README](../README.md#fill-logins-in-chromium) shows how to load it. The extension sends the address of the tab to `envault-gui`, which the browser starts as a native messaging host. The window lists the logins that have a website on the same host, each with its vault and a masked username such as `a***@example.com`. Two names that would look alike show one more character each, such as `al***@example.com` and `an***@example.com`. At least one character of a name stays hidden, so `ab@example.com` and `ac@example.com` read `***b***@example.com` and `***c***@example.com`, and a one-letter name reads `***@example.com`. It picks none for you when there are several.

- Only an `https` page is filled, and only if the host of a website is exactly the host of the page. `www.example.com` and `example.com` differ, and so does another port. A website without `https://` counts as `https`; an `http://` one never matches. Write a non-ASCII host in its `xn--` (punycode) form.
- On a page without a password field, the username is filled only if the page marks one field for it or only one field can take it.
- One Allow fills the username and password once. Nothing is remembered, and `blocked` does not stop it: the Allow is the approval.
- A login whose secrets ask for the master password before showing asks for it here too.
- With `approval password`, polkit asks for your Linux password after Allow.
- The extension fills the top page only, not frames, and no TOTP code. If the tab has left the site meanwhile, it fills nothing.
- The window ends after 10 minutes without an answer.

The package registers the host for Google Chrome and Chromium. Another browser of that family needs a copy of `io.github.thanhbinh1905.envault.json` in its `NativeMessagingHosts` folder.

## Import from Bitwarden

In Bitwarden, export your vault with the file format `.json`, not `.json (Encrypted)`. Then use **Import from Bitwarden** in the app, or:

```sh
envault import --from bitwarden < bitwarden-export.json
```

With a server vault connected, envault asks which vault gets the items; `--to <vault>` and `--local` answer it beforehand. envault keeps the export in memory only.

- A login becomes an [item](#items) with `USERNAME`, `PASSWORD`, `TOTP`, its websites, its notes as `NOTE` and each custom field under its name. Secure notes and SSH keys become items of their type. A folder becomes the start of the name, such as `work/example-shop`.
- Logins and notes start [blocked](#blocked-secrets).
- Cards, identities, items in the trash, items without values and passkeys are not imported. The result lists them.
- Importing again leaves unchanged items alone. An item with another password or other values keeps those in envault, and the result lists it apart from the skipped ones. If its name or username changed in either place, it comes in as a second item.

Before you rely on envault:

1. Back up the vault with `envault backup <file>` to a USB stick or another place that a spare computer or a new user account can open.
2. There, run `envault restore <file>` with the same master password and open a few secrets with `envault show <name>`. Do not try it over the vault you back up. For items in a server vault, which a backup does not hold, check them on another computer connected to that server instead.
3. Delete the export file and empty the Trash. The file holds every value in plain text.
4. Keep Bitwarden for a month, until you no longer need it.

## Forgotten master password

There is no reset and no recovery key. Run `envault status`.

### The vault is unlocked

You can still copy every value into a new vault. Until you finish, do not log out, reboot or update envault. Do not run `envault lock` before step 3. With `auto-lock` on, do not pause longer than its time.

1. List the names, and make a folder for the values. `$XDG_RUNTIME_DIR` is in memory and gone after a logout.

   ```sh
   envault list
   mkdir -m 700 "$XDG_RUNTIME_DIR/rescue"
   ```

2. Run this once for each name, with a file of its own, and allow the request:

   ```sh
   envault run -s V=shop/TOKEN -- sh -c 'umask 077; printf "%s\n" "$V" > "$XDG_RUNTIME_DIR/rescue/shop_TOKEN"'
   ```

3. Check that each name has its file. Then lock the vault and move it away:

   ```sh
   ls "$XDG_RUNTIME_DIR/rescue"
   envault lock
   mv ~/.local/share/envault/vault.age ~/vault.age.forgotten
   ```

4. Store each value again. The first `set` asks for the new master password.

   ```sh
   envault set shop/TOKEN --stdin < "$XDG_RUNTIME_DIR/rescue/shop_TOKEN"
   ```

5. Delete the copies:

   ```sh
   rm -r "$XDG_RUNTIME_DIR/rescue"
   ```

Ask modes and settings are back at their defaults. Set them again with `envault mode` and `envault config`. Keep `~/vault.age.forgotten` in case you remember its password.

### The vault is locked

Nothing opens `vault.age` without its password. You can:

- Try the passwords that you may have used, with `envault unlock`.
- Restore a backup whose password you remember, or the dated recovery copy from your last restore. Each restore keeps the current vault as `~/.local/share/envault/vault.age.before-restore-*.age`. Choose that file in Settings or run `envault restore <file>`.

- Start over. Move the vault away, then import your `.env` files, or store new keys from each provider with `envault set`:

  ```sh
  mv ~/.local/share/envault/vault.age ~/vault.age.forgotten
  envault import .env
  ```

## Files

The vault is `~/.local/share/envault/vault.age`, one [age](https://age-encryption.org) file. If envault breaks, `age -d vault.age` and your master password open it.

The socket is `envault.sock` in the same folder. `ENVAULT_SOCKET` overrides its path.

## What the installer does

- It downloads the latest release, checks its SHA-256 checksum and installs `~/.local/bin/envault`. An update restarts the daemon, which locks the vault.
- It writes two systemd user units and starts the socket. systemd starts the daemon when a command connects. Outside a desktop session this can fail; then the first `envault import`, `envault set` or `envault restore` does it.
- The script installer places the [agent skill](../skills/envault/SKILL.md) in `~/.claude/skills` if `~/.claude` exists. It uses `~/.agents/skills` if `~/.agents` or `~/.codex` exists. The skill teaches agents the [`envault axi` commands](#commands-for-agents).
- The `.deb` places the skill at `/usr/share/envault/SKILL.md` and does not write to home folders.
- By default, the script installs `~/.local/bin/envault-gui`, a menu entry with its icon, an autostart entry in `~/.config/autostart` for the tray icon, the [browser extension](#browser-extension) in `~/.local/share/envault-extension` and its native messaging host for Google Chrome and Chromium. Use `--headless` to skip the app. This also removes a script-installed app. If the app cannot run and none was installed before, the installer installs only the core and prints a notice. If an app already exists, or you pass `--gui`, an app failure stops the install.
- Use `--remove` to remove a script install, including its systemd units and skill files, without deleting the vault. After removal, sign in through the app or run `envault import`, `envault set`, or `envault restore` to set up the daemon again. Updates do not bring back an autostart entry that you deleted.
- It names the packages that you still need for the dialogs.

Without `zenity`, answer requests with `envault approve` in a terminal. Without a graphical `pinentry`, run `envault unlock` in a terminal before `envault run`. The polkit policy is optional; [Approval](#approval) says when you need it.

Ubuntu adds `~/.local/bin` to `PATH` at your next login. If your distribution does not, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile.
