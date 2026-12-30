---
name: envault
description: Runs commands that need API keys, tokens or passwords through the envault CLI, which asks the User first. Use when the folder has an envault.toml, when a command fails because a secret or environment variable is missing, or when the User mentions envault.
---

# envault

envault gives a command the secrets that `envault.toml` in the current folder or `-s` names, after the User allows it in a dialog. `acme/prod/COOKIE` becomes the environment variable `COOKIE`, the part after the last `/`.

Use only the `envault axi` commands. The others are for the User, in a terminal. Messages from envault end with `help`, the next step.

## Run a command

```sh
envault axi run -- ./deploy.sh
envault axi run -s COOKIE=acme/prod/COOKIE -- ./deploy.sh
```

- Without `-s`, run it in the folder that holds `envault.toml`. Parent folders are not searched.
- `-s` works in any folder, can be repeated and replaces the list of `envault.toml`.
- Give your shell call a timeout of at least 120 seconds plus the time of the command. `envault axi run` waits up to 100 seconds for the User.
- Use single quotes when the command itself names a variable: `envault axi run -- sh -c 'curl -H "Authorization: Bearer $API_KEY" https://api.example.com'`. Otherwise your own shell expands it to nothing.
- By default each run asks the User once. Put steps that need the same secrets into one script and run that.
- It works on a locked vault: the User also gets a password dialog.
- `***` in the output is a masked secret. The command received the real value.

The output and the exit code are those of the command. If envault stops the command, it prints `error:` and `help[1]:` instead, with one of these exit codes:

| Exit code | Meaning | Do this |
|---|---|---|
| 2 | Wrong arguments | Use the form in `help` |
| 69 | The daemon cannot be reached | Show the User the error. In a sandbox, ask for access to the socket that `help` names |
| 75 | No answer yet | Tell the User that a request is open, then run the same command in the same folder again. It joins the open request for 10 minutes |
| 77 | The User denied it, or the approval failed | Stop and ask the User. The same command is refused for 10 minutes |
| 78 | The name, `envault.toml` or the vault needs a fix | Read the error. It names the problem |
| 126, 127 | The command cannot start | Check the program name |

## See which secrets exist

```console
$ envault axi list
vault: unlocked
secrets[2]{name,mode}:
  shop/PORT,never
  shop/STRIPE_KEY,always
```

It never prints values. The modes are `always` (asks on every run), `once` (asks once, then not again until the vault locks) and `never`. On a locked vault it exits 78, because the names are hidden. A blocked secret, such as the password of a login, is not listed, no command can use it, and `acme/shop/*` leaves it out. Do not ask the User to unblock it unless the task needs it.

To use a stored secret once, name it with `-s`. To use it in this folder every time, add it to `envault.toml`. Both take these forms:

```toml
secrets = [
    "shop/STRIPE_KEY",           # $STRIPE_KEY
    "SESSION=acme/prod/COOKIE",  # $SESSION
    "acme/stg/*",                # every secret directly in acme/stg; quote it after -s
]
```

A name without a prefix means `default/<NAME>`. Two secrets for one variable are refused.

If the secret is not stored, ask the User to add `shop/STRIPE_KEY` in the envault app. On a machine without the app, ask them to run `envault set shop/STRIPE_KEY`. They enter the value there, not in the chat.

## Check the state

`envault axi` prints `daemon: running` or `daemon: not installed`, then `vault: unlocked`, `vault: locked` or `vault: none`, and the secrets that `envault.toml` of this folder names.

Run `envault axi setup` only when the User asks to see this state at the start of every session. It changes the settings of Claude Code, Codex and OpenCode.

## Reference

<!-- Written by scripts/skill.sh from the --help of each command. -->

### envault axi

```text
Runs commands with secrets that the User allows

Usage: envault axi [list | run | setup]

Commands:
  list   List the secret names and their ask modes, never values
  run    Run a command with secrets in its environment, after the User allows it
  setup  Show `envault axi` at the start of every agent session. Only when the User asks for it

Options:
  -v, --version  Print the version
  -h, --help     Print help

Without a command it shows the state of envault and the secrets of this folder.

Examples:
  envault axi
  envault axi list
  envault axi run -- ./deploy.sh
```

### envault axi list

```text
List the secret names and their ask modes, never values

Usage: envault axi list

Options:
  -h, --help  Print help

Modes: always (asks on every run), once (asks once until the vault locks), never. Blocked secrets are not listed.

Examples:
  envault axi list
  envault axi list | grep ' acme/prod/'
```

### envault axi run

```text
Run a command with secrets in its environment, after the User allows it

Usage: envault axi run [-s [VAR=]<prefix>/<NAME>]... -- <command>...

Arguments:
  <COMMAND>...  Required, after `--`: the program to run and its arguments

Options:
  -s <[VAR=]SECRET>  Use this secret, or '<prefix>/*'; repeatable [default: the list in envault.toml]
  -h, --help         Print help

Examples:
  envault axi run -- ./deploy.sh
  envault axi run -s SESSION=acme/prod/COOKIE -s 'acme/stg/*' -- ./deploy.sh
```

### envault axi setup

```text
Show `envault axi` at the start of every agent session. Only when the User asks for it

Usage: envault axi setup

Options:
  -h, --help  Print help

Adds a hook for Claude Code and Codex and a plugin for OpenCode, for those that are installed.
Run it again after envault moved to repair the path.

Examples:
  envault axi setup
  CLAUDE_CONFIG_DIR=~/.claude-work envault axi setup
```
