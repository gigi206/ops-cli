---
description: "Edit the configuration from a browser on this machine: forms for every setting, the file as it will be written, and the trust review."
---

# `sbx web`

```
sbx web [--port <port>] [--no-open]
```

Start the web console: a page served on `127.0.0.1` for as long as the command runs. It prints the
link to the page and opens it in the desktop's browser. Ctrl-C stops it, and nothing listens the
rest of the time.

| Option | Meaning |
|---|---|
| `--port <port>` | the port to listen on, 1 to 65535 (default: one that is free) |
| `--no-open` | print the link without opening a browser |

```console
$ cd ~/code/shop && sbx web
http://127.0.0.1:40613/#ticket=5b0e…
The link opens one session, and is good for two minutes. Ctrl-C stops the console.
Press Enter for another link.
```

## What it edits

The console opens on the project of the current directory, and its top bar changes project. The menu
on the left lists the settings by subject, and a selector above them says whose they are:

- **This project**: its [`.sbx.toml`](../configuration/).
- **Every project**: the global `sbx.toml`.
- **One app**: its [profile](../apps/), or what this project alone changes of it.

[Bundles](../configuration/bundles) and [network groups](../networking/groups) have their own lists,
where apps are also created and deleted. `Ctrl+K` finds a setting by its name, its key or what it
does.

A switch or a choice that the file does not set shows what applies instead, and where that comes
from.

## What it writes

The file stands beside the forms. As you change a setting, it shows the lines the change adds and
removes, and nothing is written until you save. What you did not touch stays as it is written,
comments and layout included. The file can also be edited there as text.

A change is judged as [`sbx config`](config) judges it: one that would be ignored at launch is
refused, with the reason. A file that changed on disk since the page read it is not written over; the
page offers to load it again.

A credential is written as the [reference](../secrets/) that finds it, such as
`env://GITHUB_TOKEN`. The console never reads its value.

## Trust

What a project's config grants is listed before it is saved, and **Save and trust** approves the
contents shown as it writes them. It is offered where the contents the change was made from were
approved already, or where there was no file, and where the change takes in no mise or sops file
that was not. Contents that came from elsewhere are approved on the **Trust** page, which shows the
review [`sbx trust`](trust) prints: what they grant, and the lines that changed since the last
approval. If a file changes between the review and the approval, nothing is approved.

**Save only** writes without approving. If the project was trusted before, a launch then stops until
its contents are approved again.

## Who can reach it

A loopback port is open to every program of the machine, so the console checks each request:

- The connection has to come from a program of the user who ran `sbx web`.
- The link carries a ticket that opens one session, once, within two minutes. Press Enter in the
  terminal for another. The session lasts as long as the command and belongs to that browser tab.
- The console answers at the exact address it printed, and to calls made by its own page, so a site
  open in the same browser cannot use it.

The page loads nothing from the network. A program that already runs as you, outside a sandbox, can
write your configuration without the console, and the console does not protect against it.

The connection has to be made on this machine and by your user. A relay that opens it as another
user, root included, is refused.

## See also

- [`sbx config`](config): the same settings from the terminal.
- [`sbx trust`](trust) and [the trust gate](../concepts/trust): what approving a project means.
- [Configuration overview](../configuration/): the layers, and every field.
