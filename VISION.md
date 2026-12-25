# Vision

`envault` exists so that a person and the agents working for them can use API keys without the keys lying in plaintext files or in the agent's view.
It serves a developer on the machines they work on, desktop or headless server, Linux first, and it gives a secret to what that person allows.
It owns exactly one thing: the path from an encrypted vault to an approved use, such as a command or a web login form.

## The human decides

A value is handed out only through an approval, or through an ask mode the User set with the master password.
The approval shows the secret names, the folder, the command and the variable each secret becomes.
What cannot be shown in full cannot be approved.
The approval can be answered wherever the User is, at the screen, in a terminal or from their phone.
Asking every time is the default, and anything looser is something the User turns on.

## Simple enough to use every day

An agent needs three commands: `run`, `list` and `status`.
A new concept must remove a real step the User hit, or it stays out.
The vault is one `age` file that `age` itself can open.
`envault.toml` holds names only, so it is safe to commit.
There is one way to do each thing.

## Honest about its protection

It prevents accidents and does not claim to stop a hostile program running as the same user.
The known limits stand on the first screen of the README.
Masking output is a guard that may be extended, to the terminal too.
It reports only what it actually does.
It uses the desktop's own dialogs and tools instead of building its own security surfaces.

## Core first

The daemon and CLI are complete without any other interface.
A GUI, and later perhaps a TUI, is an add-on that holds no business logic and never reads the vault file.
The core stays small enough for one person to read, held by a line ceiling in CI.

## Scope

It is built for one person first; sharing secrets with teammates is welcome when it needs no hosted service.
It is not a cloud sync service, a proxy or HTTP broker, an MCP server or a key generator.
It stores and hands out what the User gave it, and does not log in to providers to fetch or renew credentials.
It is Linux first: today it runs on Linux desktops with systemd, macOS support is meant to follow, and Windows is not a goal.

A change aligns when it makes a secret reach the right command with fewer steps, or makes the User see more clearly what they are allowing.
A change should be resisted when it hands out a value the User did not choose to hand out, makes a service outside their machines hold a value or become required, or adds a concept only a rare case needs.
