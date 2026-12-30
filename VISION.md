# Vision

`envault` exists so that a person and the agents working for them can keep every secret of their machine in one place, and use them without the values lying in plaintext files or in the agent's view.
It serves a person who builds software, with or without a terminal, on the machines they work on, desktop or headless server, Linux first, and it gives a secret to what that person allows.
It owns exactly one thing: the path from an encrypted vault to an approved use, such as a command or a web login form.
It also keeps each vault recoverable, with backup, restore and import, and a synced vault the same on every machine connected to it.

## The human decides

A value is handed out only through an approval, or through an ask mode the User set with the master password.
The approval shows the secret names, the folder, the command and the variable each secret becomes.
For a web login it shows the site and the login.
A web login is always asked for.
What cannot be shown in full cannot be approved.
The approval can be answered wherever the User is, at the screen, in a terminal or from their phone.
Asking every time is the default, and anything looser is something the User turns on.

## Simple enough to use every day

An agent needs three commands: `run`, `list` and `status`.
A new concept must remove a real step the User hit, or it stays out.
Each vault is one `age` file that `age` itself can open.
`envault.toml` holds names only, so it is safe to commit.
There is one way to do each thing.

## Honest about its protection

It prevents accidents and does not claim to stop a hostile program running as the same user.
A filled login can be read by the page and by any program that controls the browser.
A machine can open every secret of each vault it is connected to.
The known limits stand on the first screen of the README.
Masking output is a guard that may be extended, to the terminal too.
It reports only what it actually does.
It asks in the desktop's own dialogs or in its own window, never inside a web page.

## Core first

The daemon and CLI are complete without any other interface.
The app is enough for a person who never opens a terminal.
A GUI, a browser extension, and later perhaps a TUI, are clients that hold no business logic and never read the vault file.
A desktop install includes the GUI, and a headless one leaves it out.
The core stays small enough for one person to read, held by a line ceiling in CI.

## Scope

It is built for one person first; sharing secrets with teammates is welcome when it needs no hosted service.
It is not a hosted service.
The User may keep encrypted vaults on servers they run. Each server holds one vault and never gets the master password or a readable value.
It is not a proxy or HTTP broker or an MCP server.
It stores and hands out what the User gave it or asked it to generate, and does not log in to providers to fetch or renew credentials.
It is Linux first: today it runs on Linux desktops with systemd, macOS support is meant to follow, and Windows is not a goal.

A change aligns when it makes a secret reach the right command or login form with fewer steps, or makes the User see more clearly what they are allowing.
A change should be resisted when it hands out a value the User did not choose to hand out, makes a service outside their machines hold a value or become required, or adds a concept only a rare case needs.
