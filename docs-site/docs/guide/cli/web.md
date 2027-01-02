---
description: "The configuration, the checks, the upgrades, the storage, the plugins, the sessions and the requests that wait for an answer, from a browser on this machine."
---

# `sbx web`

```
sbx web [--port <port>] [--no-open]
```

Start the web console: a page served on this machine for as long as the command runs. It prints the
link to the page and opens it in the desktop's browser. Ctrl-C stops it, and nothing listens the
rest of the time. Put in the background of its terminal, it goes on answering, and reads Enter again
once it is back in the foreground.

| Option | Meaning |
|---|---|
| `--port <port>` | the port to listen on, 1 to 65535, but for the [few no browser opens](https://fetch.spec.whatwg.org/#port-blocking) (default: one that is free) |
| `--no-open` | print the link without opening a browser |

```console
$ cd ~/code/shop && sbx web
http://127.92.140.7:40613/#ticket=5b0e…
The link opens one session, and is good for two minutes. Ctrl-C stops the console.
Press Enter for another link.
```

## What it edits

The console opens on the project of the current directory, and its top bar changes project. When the
folder of the project is gone, loading the page again goes back to the one the console was started
in. The menu on the left lists the settings by subject, and a selector above them says whose they
are:

- **This project**: its [`.sbx.toml`](../configuration/).
- **Every project**: the global `sbx.toml`.
- **One app**: its [profile](../apps/), or what this project alone changes of it.

[Bundles](../configuration/bundles) and [network groups](../networking/groups) have their own lists,
where apps are also created and deleted. An app that this project alone declares is listed with the
others, with a note that says so.

What still uses a bundle or a group is named before you delete it: for a bundle the app profiles,
and for a group the global settings, the profiles, the bundles and this project. A bundle used by a
project's own `[app.<name>]` is not looked for, and neither is a group that another project names.

The overview and the list of apps tell what each app starts and how many sessions of it run now. Each
has a button to start it and one to upgrade it. The overview also names what waits for your answer in
this project, the addresses refused that [no rule is about](#connections), and those a session
[reached for the first time](#connections).

`Ctrl+K` finds a setting by its name, its key or what it does. It also finds a page, an app, a
session that runs, and what can be done from anywhere, such as starting an app or opening another
project. It leads to the page that does it, and starts nothing by itself.

A switch, a choice or a number that the file does not set shows what applies instead, and where that
comes from. A setting that a launch reads in some files alone is offered for those only.

### Lists of rules

A list of rules is there to be read, one line per entry: destinations, programs, project files,
system calls and devices, those of a group or a task included. A line opens on what its entry does.
An entry that `sbx` refuses is marked, with the reason, and so is an allowed one that matches every
host or every program.

**Edit** turns the list into fields, and **Done** brings the lines back. The lines describe the list
as it is on the page, saved or not.

**Destinations** of [`[network]`](../configuration/network). The line opens on the destination, and
whether its subdomains are covered, the [ports](../networking/rules#ports), the
[methods](../networking/rules#method-scoping), and the
[kind of connection](../networking/rules#layers-inspected-over-tls-default-cleartext-http-raw-tcp).
A [group](../networking/groups) opens on the rules it stands for. The three lists read a rule
differently, and each line says what its own list does with it:

- an allowed destination that names no method is open to the
  [`default_methods`](../networking/modes#default_methods-apps-only) of the app that reads it;
- a refused one that names no method covers them all, WebSocket included, but only on the ports it
  names;
- one kept out of the log is so on every port, or on the ones a [pattern](../networking/rules#regex)
  matches.

A path is shown as it is [matched](../networking/rules#path-canonicalization), whatever the entry wrote.

The app's `default_methods`, the groups, the credentials and the reserved destinations are the ones a
launch takes now, from the saved files.

**Programs** of [`[proc]`](../configuration/proc#rule-grammar). The line opens on the programs the
rule names, by name or by path, and on its effect under the [mode](../configuration/proc#modes) shown
above the lists, saved or not. A refused program is stopped under `enforce` and `ask`, and an allowed
one changes something under `ask` alone: a rule that changes nothing says so on its line. One that
does also says what it leaves open, such as the same program started by another path.

**Project files** of [`[fs]`](../configuration/fs#the-grammar). The line opens on where the entry is
looked for, what the sandbox makes of the file, whether a file added later is covered, and what
becomes of a [link](../configuration/fs#deny-and-readonly). It does
not list the files matched today: [`sbx test fs`](test) answers for a path. An entry that stops every
launch is marked.

**System calls** of [`[seccomp]`](../configuration/seccomp#the-grammar) and **devices** of
[`[devices]`](../configuration/devices#the-grammar). A system call opens on how much of it is given
back, and on the [risk](../configuration/seccomp#cautions) that comes with it. A device opens on
whether this machine has it.

**A network group**, on its own page, opens each entry on the destination, the ports and the methods
it names. What becomes of it depends on the list that names the group, so the line of the group in
that list tells the rest.

**A task** has lists of its own, and the destinations and programs of the session do not apply to
it:

- a [destination](../tasks/network) that names no method is open to every one, whatever the
  `default_methods` of an app. A `tcp://` one also says how the command gets to it: as it would
  outside a sandbox, through ssh alone, or by a tunnel the client has to open;
- a [program](../tasks/execution#what-the-command-may-run-spawn) named without a path is the one the
  task's sandbox finds, and the line says who may start it, and what it may start in turn. An
  interpreter is pointed out;
- a [closed file](../configuration/fs#opening-a-path-for-one-operation) it may read says which files
  the entry names. It opens only what the unreadable files of the project include.

### Find files to close

**Find files to close**, on the **Files** page of a project or of an app within it, looks through the
project for the files that usually hold credentials: environment files, keys and certificates, and
the credentials of tools such as npm, git or Terraform. Each `[fs] deny` entry it proposes is listed
with the files it closes today, and the ones you keep ticked join the unreadable files of the draft,
to review and save like any other change. What the settings close already is counted and not proposed.

A launch closes [a limited number of files](../configuration/fs#prefer-a-directory) one by one. No more
is proposed than it takes with the draft, and the entries past that are named: close whole folders for
them instead. A file whose path no entry can be written for is named too.

An entry covers one folder, and closes what is there when the sandbox starts. A file that comes up
later in another folder is not covered:
[`scan`](../configuration/fs#scan-closing-a-file-by-what-it-holds) closes a file by what it holds,
wherever it is. A template such as `.env.example` stays open. The folders that hold what was installed
or built, `node_modules` or `target` for example, are not looked through, and the window names them. It
also says when a project holds too many files to be looked through to the end.

### Find a tool

**Find a tool**, on the **Packages** page, looks a name up as [`sbx search`](search) does and lists the
nix packages that carry it. **Add to the packages** puts the one you choose in the list, under its
own name, and you save it like any other change. The version is the one the
[`nixpkgs`](../configuration/nixpkgs) source in use has.

One exact version is declared in the [`[tools]`](../configuration/tools) of the project's
`mise.toml`, which the console does not edit: it gives you the line to write there.

The name is sent to [nixhub](https://www.nixhub.io/) when you press **Search**, and not as you type.

### Import and export

**Export**, on the page of an app, a bundle or a network group, downloads its file as it is saved,
comments included. An app that this project alone declares is given out as the profile it would have.
The file is one that `sbx app import`, [`sbx bundle import`](bundle#sbx-bundle-import) and
`sbx net groups import` read.

**Import…**, on the lists, brings such files in. Which of the three each one holds shows in what it
declares, so choose an app together with the bundles and the network groups it names: the page says
which of those are neither among the files nor here. It lists what each file brings, and the lines it
changes in the one it would replace.

Nothing is written before you press **Import**, and nothing at all while one of the files is refused.
Each takes the name of its file, which you can change there. A file that changed here since the page
showed it is not written over. The one that is replaced is kept beside it, as
`<name>.toml.replaced`, and a file that is a link is not replaced:
[`sbx app import --force`](app#importing-what-it-references-in-one-gesture) does the same.

## What it writes

The file stands beside the forms. As you change a setting, it shows the lines the change adds and
removes, and nothing is written until you save. What you did not touch stays as it is written,
comments and layout included. The file can also be edited there as text.

A change is judged as [`sbx config`](config) judges it: one that would be ignored at launch is
refused, with the reason. What you typed in a list is part of the change, added or not, and a variable
that has a name and no value has to be completed, or cleared, before you save.

**Try it on past requests**, under a change of the network rules in the project's file, its own or
the ones it gives an app, tells what the change makes of the requests its sessions already sent:
which ones it would refuse, which it would ask you about, and which it would let through, with the
rule that decides and how many times each was asked for. A project whose settings wait for your
approval has nothing to compare with until you review them.

- The requests are those of the sessions that run, the latest of each, and those of the ones that
  ended with a [record](../configuration/observe), which is off by default and leaves out the
  refusals a [`mute`](../configuration/network) rule silences. A request nobody made yet is not
  among them, so a change that alters nothing here may still refuse something later.
- The rules as saved are compared with the change. What a session answered at the time does not
  count: it may have run under other rules, or you may have answered for them.
- Both are read as a launch reads them, with
  [the addresses `sbx` opens by itself](../networking/modes#the-built-in-self-equip-set): a change is
  told of one of those only when a `deny` closes it, or no longer does. What building an
  [image](../configuration/distro) asked for is told as refused where a session would ask you.
- What a [guard](../networking/observability#sbx-net-stats) stopped is left out, since no rule
  changes it, and so is what a [task](../tasks/network) asked for, which has rules of its own.

The files are read again when you open a page of the console, and when you come back to its window. A
file that changed on disk under a change of yours is not written over; the page offers to load it
again. One that was saved and could not be read back is told as saved: **Read it again** gives it back,
with what you changed since.

A session reads its settings when it starts. When one that read the file is running, saving says that
it keeps those it has: stop it and start it again, or give it a [rule of its own](#sessions).

A credential is written as the [reference](../secrets/) that finds it, such as
`env://GITHUB_TOKEN`. Its value is read when you ask whether it is [found](#credentials), and never
shown.

## Trust

What a project's config grants is listed before it is saved, and **Save and trust** approves the
contents shown as it writes them. It is offered where the contents the change was made from were
approved already, or where there was no file, where the approval goes on covering the same mise and
sops files, and where what it grants can be told. When your last change was not in what the page showed as
you pressed it, nothing is written: the page shows it, and you press again.

Contents that came from elsewhere are approved on the **Trust** page, which shows the review
[`sbx trust`](trust) prints: what they grant, and the lines that changed since the last
approval. A grant that more than five apps receive unfolds into the names of all of them. If a
file changes between the review and the approval, nothing is approved. Once the project is
approved, **Take back your approval** on the same page does what [`sbx untrust`](untrust) does.

**Save only** writes without approving. If the project was trusted before, a launch then stops until
its contents are approved again.

## Requests

Under [`[network] mode = "ask"`](../networking/ask) a request the rules do not decide waits for a
person, and so does a program under [`[proc] mode = "ask"`](../configuration/proc). The **Requests**
page lists both, for every session of the machine. The top bar and the title of the browser tab
count them wherever you are in the console. While the console runs, a click on the
[notification](../configuration/notify#what-waits-for-your-answer) of what waits opens this page.

Each one says which session asks and what for, and is allowed or denied for as long as you choose:

| Choice | What it decides |
|---|---|
| **Once** | what waits, and nothing after it |
| **One hour** | the same thing asked again within the hour, then it asks again |
| **This session** | the same thing asked again, until the session ends |
| **Always** | the same, and then in later launches, once you save the [rule](#always) it shows |

A request whose program is seen to have stopped waiting says it
[gave up](../networking/ask#the-workflow): allowing it sends nothing, and the last three
decide the next one.

The last three decide a request by its host and port, whatever its method and path. A
[WebSocket](../networking/ask#remembering-vs-persisting-an-answer) still needs a rule of its own.
They decide a program by **This file**, the one at that path, or by **Any *name***, every program
of that name wherever it is. A program that no rule names alone can only be answered this once. A
script whose interpreter is what waits is one: add a rule for the interpreter on the **Programs**
page.

**One hour** ends what the session remembers, not what it let through: a tunnel, a WebSocket or a
long answer opened within the hour is not cut. A session started by an older sbx holds no answer for
a time. It answers a request this once, or leaves a program waiting, and the page says so. A session
that already answers this way until it ends goes on doing so.

A request that a tool retried is one line, answered at once with its retries. **Deny all** and
**Allow all** answer what the page shows, one by one and this once: what arrives after the page was
drawn stays waiting.

A program is refused when nobody answers in time, and the page counts the seconds left. A request
waits for as long as [`ask_timeout`](../networking/ask) says.

### Always

**Always** answers for the session at once, so nothing waits while you read. The console then shows
the rule that has later launches answer the same way: the config of the session's project, the lines
that change in it, and what they grant. **Save the rule** writes that text and trusts it, and is
refused if the file changed in between. **Not now** writes nothing, and the answer ends with the
session.

The rule of an [app](../apps/) goes in the project's `[app.<name>]` table, where it adds to the app's
profile in this project alone. A program rule for an app that runs under the project's `[proc]` goes
in that table instead: the page says so, and every launch of the project that has no `[proc]` of its
own reads it. An app reads a rule with no method as its
[`default_methods`](../configuration/network#default_methods-apps), so a rule for another method is
written `{*} <host>`, which covers them all.

The console offers a rule only when it adds to the policy the launches have. Otherwise it says
why, and leads to the page where you can act when there is one:

- the project's config holds contents you have not approved: they are [reviewed](#trust) first;
- the policy comes from the global config or from the app's profile, and a table written in the
  project would [replace it](../configuration/network#what-a-table-does-not-inherit): the rule is
  added there, on the **Network** or the **Programs** page;
- a `deny` rule covers it, since a `deny` wins over an `allow`.

## Sessions

The **Sessions** page lists what [`sbx session ls`](session#ls) lists. A session opens on the
programs it runs and the rules it was given while it runs, whether from this page or from a
terminal. What `sbx` itself runs around those programs is folded under them, with its number:
[`sbx proc ls`](proc#ls) shows all of it. The first 500 processes are listed, and the others counted.
**Connections open now** lists what
[`sbx net live`](net#sbx-net-live) lists for that session: where each goes, for how long, and what
went each way. All of it follows the session while it is unfolded.

**Stop it** does what [`sbx session stop`](session#stop) does, after a confirmation.

**Give it this rule** adds one without waiting for the session to ask: an address or a program it
allows or refuses from then on, or an address it leaves out of its log. It is what
[`sbx net allow --session`](net#sbx-net-allow-and-deny) and [`sbx proc allow --session`](proc#--session-load-a-rule-into-a-running-session) do, for that
session alone. It decides until the session ends, or for the time you choose: a rule given for a time
shows how much of it is left. **Take it back** ends one before, as
[`sbx net unallow --session`](net#sbx-net-unallow-undeny-and-unmute) does: what the rule let through by
then is not cut. A session is offered only the rules it applies: none about addresses when nothing
filters its network, none about programs when it does not control them.

A session that was reached and did not say what it has waiting is named as such on both pages, and
the top bar says that it does not answer. It may be stopped or stuck, and it may have something
waiting.

A console that does not answer within ten seconds is told as such on every page, until it does. That
is what one suspended with `Ctrl-Z` does: bring it back with `fg` in its terminal.

### Start a session

**Start a session**, on the overview and on the **Sessions** page, runs a command or an app in the
folder of the project of the top bar. An app also has **Start it** on its own page.

| Where it runs | What for |
|---|---|
| **In a terminal here** | an agent, a shell, or anything that draws on a [terminal](#terminals) or asks questions in one. It goes on when you leave the page, and ends when the console stops. |
| **In the background** | what needs nobody, as with [`sbx run --detach`](run) or [`sbx app run --detach`](app). It has no terminal, and goes on when the console stops. |

The command is typed on one line, as in a terminal: quotes keep words together. No shell reads that
line, so a `|`, a `>` or a `$HOME` reaches the program as it is written. The page points them out, and
**Have a shell read it** turns the line into an `sh -c`. In a terminal, an empty line opens a shell in
the sandbox. For an app, the line holds the arguments given after its own.

Before you start it, the page shows the `sbx` command it runs, what the session gets once every
setting is put together, and whether the project's config is approved. One that changed since its
approval stops every launch, so it is [reviewed](#trust) first.

**Record the programs it starts and the project files it writes** is
[`--observe`](run#observing-a-run---observe), on unless you turn it off, since a session cannot be
recorded once it runs. A program that lasts less than about 300 ms can be missed.

A first launch downloads what the sandbox is made of, which can take minutes. In a terminal, it shows
there. In the background, the page shows what the launch says, and opens the [output](#output) of the
session once it runs. It waits for you first when the launch gave a warning. When nothing starts, the
page keeps the message that says why, and **Change it** goes back to the line you typed. When the
session is over by then, the page shows what it printed.

You can leave the page meanwhile: the **Sessions** page says that a session is starting, or that it
did not start. **Cancel it** ends a start that is under way, with what it was downloading or
installing. What was installed by then is kept for the next one.

- It gets the environment `sbx web` was run in, which is where a credential such as
  `env://GITHUB_TOKEN` is looked for.
- The console starts one session at a time in the background, and none there while an
  [upgrade](#upgrades), a [cleaning](#free-room) or a change to a [plugin](#plugins) or its store is
  under way.

#### For one launch only

**Change something for this launch only** lays [overrides](../configuration/overrides) over the
settings, and saves none of them. The posture of the network, of programs, of windows and of
notifications, the graphics card, the sound, variables, folders, ports, packages, limits, system calls
and devices each have a field, and **Any other setting** takes the lines a config file would hold.
Under them, the page shows what they give the session that its settings do not, and what `sbx` would
refuse: nothing can be started until that is changed.

They are given to `sbx` on its command line, which the other programs of the machine can read for as
long as the session runs. A credential goes in the settings instead, as a [reference](#credentials).

#### Learn what an app needs

For an app in a terminal, **Learn what this app needs** starts it with
[`--net-learn`](app#learning-an-apps-egress---net-learn), with
[`--proc-learn`](app#learning-what-an-app-runs---proc-learn), or with both. Nothing more is opened
while it runs. When it ends, its terminal shows the rules that come of the addresses it was refused and
of the programs it ran, one for each site, path or request, and one for each name or path.
**The rules** says where they go: nowhere, the project's config, or the app's profile. An app whose
network nothing filters has no refused address to learn from, and one that already asks before a new
program runs teaches no program: the page says so in place of the choice. A session that learns is not
[recorded](run#observing-a-run---observe).

### Terminals

A terminal of the console is one like any other: colours, full-screen interfaces, the mouse and the
size of the window are the program's. The **Sessions** page leads back to each, and **Open a shell in
it**, in any running session, opens a shell beside what runs there, as
[`sbx session attach`](session#attach) does.

The console holds the screen, so a page that is loaded again, or opened in another tab, finds it as
it was, with the last 5000 lines that went by. **Close it** asks what runs there to end, and kills it
if it is still there after 10 seconds. A shell opened in a session closes alone, and the session goes
on.

**Full screen** leaves the terminal and one row above it, which also says when a
[request](#requests) waits for you. In a browser that can leave `Escape` to the program,
such as Chrome or Edge, it takes the whole screen, and `Ctrl+W`, `Ctrl+T` and `Ctrl+N` reach the
program too. In another it fills the window, and those three keys stay the browser's.

| Keys | What they do |
|---|---|
| `Ctrl+Shift+F` | enter full screen, or leave it |
| `Ctrl+Shift+↑` | leave the terminal for the buttons of the page |
| `Ctrl+C` | copy the text you selected; with none, interrupt the program |
| `Ctrl+V` | paste, in one piece for a program that asks for it |
| `Shift+Enter` | a new line, in the agents that tell it from `Enter` |
| `Shift` with the mouse | select text, or scroll, where the program uses the mouse |

- The console holds 16 terminals. One whose program has ended gives its place to a new one.
- What a program sets as its title shows above its terminal. It cannot read what you copied, nor
  what you typed elsewhere.
- When some of what you type may not have reached the program, nothing more is sent until you press
  **Type again**: the rest alone would be another command than the one you typed.
- Pictures are not drawn, and a link is opened by selecting its address.

### Activity

**Follow what it does**, in a session, opens its feeds in one column of time, as
[`sbx logs --follow`](logs) shows them: the programs it starts, where it connects, the files it
writes, what it asked your keys and its plugins, and the operations it ran. The words of each line
are the ones [`sbx logs`](logs#what-it-shows) uses.

New lines arrive every second and the last one stays in view. Scroll up and the page stays where
you are, with a button that counts what came since and goes back to the end. The buttons above the
lines keep one feed, **Refused or asked only** keeps what was refused or waited for an answer, a
secret seen crossing a WebSocket and a credential that was refused and could not be renewed, and the
search keeps the lines that hold a text.

Above the lines, a strip shows when they happened, with a row for each feed. What was refused stands
as tall as its row, what was asked about is hollow, and a hatched mark stands where events went by
unread. It is a slider: click a time to bring its line into view, or use the arrow keys to go from
one mark to the next, over the times where nothing happened. It follows the choices above, and shows
the lines the page holds, the last 2000: a dashed edge says that earlier ones are not among them.

**Why?**, on a line that says a request or a program was refused, tells the reason and what changes
it:

- When the [rules](../networking/rules) refuse a request, or when you allowed it after the program had
  given up on it, the page shows the rule that has the later launches let it through, and what
  writing it does to the project's config. **Save the rule** writes it and trusts the result, as the
  [answer **Always**](#always) does. **Allow in this session** gives the rule to the session alone,
  while it runs. When there is no rule to write, the one the session would be given is shown on its
  own.
- When a `deny` rule names it, no rule beats that one: the page names it, and leads to the settings
  that hold it.
- When one of the [guards](../networking/observability#sbx-net-stats) stopped it, whatever the rules
  say, or when it was allowed and then failed, the page says so and offers no rule. Where the
  settings have a say in what the guard stops, it says which: a rule that names the exact host opens
  a private address, a `tcp://` rule an address with no name, and an address can be held for other
  programs. It offers no rule either for a link-local address, which is where a cloud machine reads
  its credentials, nor for a multicast or unspecified one: no rule opens these.
- What a [task](../tasks/) asked for is set with the task, so no rule of the project is offered for
  it. Nor is one for a request of an image build, or for a line that does not say who asked, which
  is what a session started by an earlier sbx records.

**Sort the refusals** looks at all of them together, once a session has shown what it needs. The button
counts the refusals among the lines shown, so a search or a filter narrows what it opens:

- Each address and each program is listed once, with how many times it was refused and why, the most
  refused first. Nothing is ticked in advance: what you leave stays refused.
- **Allow in this session** gives the ticked ones to the session, while it runs.
- **See the change** shows the rules for the ticked ones as one edit of the project's config, with what
  it grants. **Save** writes it for the later launches, and trusts the result.
- What no rule is offered for is listed apart, with the reason: a guard stopped it, a `deny` rule of
  the settings wins over any `allow`, or a task or an image build asked for it.
- It says so when lines are missing from the page, since more may have been refused than it lists. It
  lists 100 addresses and programs at most, and counts the others.

It works the same on a session that has ended, from the record it left on disk.

**Deny**, on a line that says a request or a program was let through, refuses it from then on. It
shows on the line you point at, or reach with the keyboard: Tab stops once in the lines, and the
arrow keys go from there to the other lines and to the other buttons of a line, Home and End to the
first line and the last. The page shows the rule before anything is written:

- **Deny in this session** gives the rule to the session, while it runs. Its next request there is
  refused, and what is already open goes on. The rule is [taken back](#sessions) on the Sessions page.
- **Save the rule** writes it to the project's config for the later launches, and trusts the result. It
  is there unless they would refuse the address already.
- The rule of a request covers the whole address on its port, whatever the method or the path. To close
  less, or more, write the [rule](../networking/rules) in the settings.
- The rule of a program covers **Any *name***, every program called that wherever its file is, or
  **This file**, the one at that path alone. A program is looked for in one folder of the `PATH` after
  the other, with a line for each, so a line may be about a file that is not there: the rule for that
  file alone closes nothing. A copy under another name is refused by
  [neither](../configuration/proc#prefer-a-basename-and-what-a-path-rule-costs).
- The addresses sbx [opens by itself](../networking/modes#the-built-in-self-equip-set) can be
  denied the same way. The page says so, because what comes from there can no longer be installed.
- A raw tunnel (`tcp://`) has no such button, nor has what a [task](../tasks/) or an image build asked
  for, nor a program of a session that does not control the ones it starts. Nor has a line that does not
  give the full path of one program: a script started from its own folder, or a program handed to a
  loader.

**Open**, on a request that was let through, shows what it carried: the headers it sent, the ones it
got back and, when they are kept, the start of the two contents. It is there in a session launched
with [`[network] capture`](../networking/observability#seeing-the-traffic-network-capture), and shows
what [`sbx net logs --with-body`](../networking/observability#sbx-net-logs) does, for one request:

- The [secrets sbx knows](../networking/observability#what-a-capture-never-contains) are masked, and
  the headers it adds are given by name. Anything else
  [shows as it crossed](../networking/observability#what-a-capture-can-still-show).
- An exchange is kept once it is over, so one still under way has nothing to show. **Read again**
  asks for it anew, and for the messages of a WebSocket that is still open.
- The session holds the latest exchanges, in memory, and they go with it. A line whose exchange it no
  longer has says so, and the record of a session that has ended holds none.

About the lines themselves:

- A session records only what its launch set up. What it does not record is listed under the lines,
  each with [what it needs](logs#a-feed-that-is-not-recording-says-so).
- The files are those written in the project, [by any session that shares it](fs#logs).
- The page keeps the latest 2000 lines and counts the earlier ones it leaves out. Events that
  the session no longer held when the page read it, on opening it or since, are counted where they
  are missing.
- A session that does not answer is named, and asked again from where the page was.
- When the session ends, the lines stay until you leave the page. When it kept a record, **Read all
  it did** reads the whole of it in their place.

The sessions of the project that have ended are listed under **Finished**, on the Sessions page,
with what each left:

- **What it did**, when it ran with [`[observe] record`](../configuration/observe). Its record is
  read in the same lines, with what it did not record and why. The page keeps the latest 2000 lines
  there too, and [`sbx logs`](logs) reads all of them.
- **What it printed**, when it ran in the background. Its [log](session#logs) outlives it, and the
  hundred most recent are kept. When the kernel gave one PID to two sessions, the log is the first
  one's: the second is listed for its record alone.

### Files written

**Files written**, beside the activity of a session, lists each file it changed in the project once,
with the last of its changes: what to read before you run any of it. The files something runs later,
[outside the sandbox](../concepts/security-model#where-the-protection-stops), come first, each with
what runs it: a `package.json`, a `Makefile`, a CI workflow, a git hook kept in the project.

- They are told by their names alone. Any other file runs as well once a command you type uses it, so
  the list says where to start, and never that the rest is safe.
- The list is that of [`sbx fs logs`](fs#logs), and has [its limits](fs#scope): the session has to
  record what it does, nothing is told of `.git`, `node_modules`, `target` and `.venv`, and what your
  editor writes in the project is listed too.
- At most 2000 files are listed, those that run later and then the latest ones. Changes the session no
  longer held when the page read it are counted, and what the session itself could not see, such as a
  folder it could not watch, is written above the list.
- A session that has ended is read from its [record](../configuration/observe), when it kept one.

### Output

**Read what it prints**, in a [detached session](session#logs), shows its output as it comes, with
the same search and the same limit of lines. A long output opens on its end, and the page says that
earlier output is not shown. A log is named by the pid of its session, and the system may give that
pid to another one later: once a session has ended, the first and the last 64 MiB of the log are
searched for where its own output starts and stops. A session that has a terminal prints on it, and has no output here.

The page shows text. Colours, cursor moves and window titles are left out, and a line the program
writes again, such as a progress bar, is shown as it was written last. The screen of a full-screen
program does not read well this way: [`sbx session logs`](session#logs) replays it in a terminal,
with every byte as it was printed.

### Tasks

**Run its tasks**, in a session that declares [tasks](../tasks/), lists them on one side and their
runs on the other. Opened, a task says what `sbx task show` and `sbx task secrets` do: the command
it runs, its limits, what it reaches, and the names of the secrets it is given.

Its form has a field for each [parameter](../tasks/parameters): the declared values to choose from,
or a text and the pattern it has to match. A field left as it is takes the default of the task. The
variables of `env_allow` have a field too. **Run it** does what
[`sbx task run --detach`](task#--detach) does, and what the session refuses is said beside the form.

A run is listed whoever asked for it, you or the program in the sandbox:

- **Stop it** ends one that is running, as [`sbx task stop`](task#stop) does, after a confirmation.
- What a run printed comes whole, once it is over, for one that was started detached. A session
  keeps the results of the last 32.
- What the program in the sandbox ran went to it, and is not read here. That it ran, how it ended
  and how long it took are.
- The latest 50 are listed. The [activity](#activity) of a session that keeps a record holds the
  others, and outlives it.

What you type for a task stays in its field. It may be a secret, and the console keeps it nowhere
else.

## Connections

The **Connections** page counts what [`sbx net stats`](net#sbx-net-stats) counts: for each address
the sessions of the project asked for, how many requests were allowed, refused by a rule or by you,
or stopped by one of the [guards](../networking/observability#sbx-net-stats) that hold whatever the
rules say. The most asked for comes first. The list is kept to one app, to what was refused or
stopped, to what was reached for the first time in the last day, or to the addresses that hold a text.

- **Check it**, beside an address that was refused, opens the [Checks](#checks) on it.
- The overview names the three most refused addresses that no rule is about, those of the project's
  apps included. One leaves that list once a rule allows it, denies it or
  [mutes](../networking/observability#muting-noisy-refusals-network-mute-selinux-dontaudit) it.
  Nothing is listed where the rules ask you, or refuse nothing by default.
- The overview also names the three latest addresses that a session of the project was let out to for
  the first time, with how long ago and the app that went there. One leaves that list after a day, or
  once a rule names it: a rule for a whole domain is not enough. The addresses [always open](../networking/modes#the-built-in-self-equip-set)
  are not listed. Nothing is while every address is new, as in a project that has just begun or whose
  counters were cleared, and an address reached before sbx kept that date counts as known. Clearing
  the counters of one app alone makes the addresses that only it had reached new again.
- The counts outlive the sessions. **Clear the counters** forgets them, for the project or for the
  app the list is on, after a confirmation. A session that still runs keeps its own, which show
  again at its next request.
- A session is counted when rules decide where it connects. One with the network of the machine, or
  with none, has nothing to count.
- Past a [number of addresses](../networking/observability#sbx-net-stats), the others are counted
  together in one line, so the total is still every request.
- A file of counters that cannot be read, or cleared, is named: which project it counts for is in the
  file.

## Checks

**Checks** answers before you start anything, for the project of the top bar or for one of its apps.
Nothing is asked when the page opens. The answers are about the files as they are saved, so a change
you did not save does not count, and the page says so.

### Would it be allowed?

Name an address, a file or a program, and the page says what a sandbox makes of it, with the rule
that decides. It is what [`sbx test`](test) answers. No request is sent and no program is run. For a
script, the answer is about its own file: the program its first line names is decided too, and is
asked about by its own name. Under a [mode](../configuration/proc#modes) that stops no program, the
answer is that it runs, whatever the rules say.

### Credentials

**Look for all of them** tells which credentials are found where the settings say they are, as
[`sbx secret check`](secret#check) does, and what happens without one that is not. **Try it** looks for
one [reference](../secrets/resolvers) before you write it in the settings.

A credential is really read for this, on this machine, as at the start of a session. A plugin can
reach its service or ask you to unlock a vault, outside the page, and **Stop** gives up the wait. The
value is neither shown nor kept. `env://` is looked for in the environment `sbx web` was run in.

### This machine

**Check this machine** runs [`sbx doctor`](doctor): what a sandbox needs from the machine, whether it
is there, and what to do when it is not.

## Upgrades

**Upgrades** runs [`sbx upgrade`](upgrade) for the project of the top bar: for the project and its
apps, or for one app, which also has **Upgrade it** on its own page. **Everything** is the default,
and each [target](upgrade) of the command but `self` can be chosen alone. One that selects no work
for an app is off for it. The page shows the `sbx` command it runs.

**Check what would move** is [`--dry-run`](upgrade#checking-before-rolling): it reports what an
upgrade would do and installs nothing. **Upgrade**, under that report, then runs the same one for
real. Each source is asked again then, so what moves can differ from the report.

The page shows what the command says as it goes, and tells how it ended. When a part of it failed,
what the others moved stays moved, and **Upgrade again** retries. What a package manager or an
install step prints in a sandbox shows once that part has ended. You can leave the page meanwhile:
the menu says that an upgrade is under way, then that it has ended, until you close its report.

**Stop it** asks the command to end, and kills it if it is still there after 10 seconds. Everything
it started ends with it. What had moved by then stays moved, and the next upgrade does the rest. An
install step that is cut short leaves what it had written: upgrade that app again to run it through.

- Upgrading one app runs its [install step](../configuration/bundles#the-install-step) whatever its
  guard says, which downloads the app again.
- The console runs one upgrade at a time, and none while a session is being started, room is being
  [freed](#free-room) or a [plugin](#plugins) or its store is being changed. An upgrade goes on when
  the console stops, and the report is then lost.
- `sbx` itself is upgraded from a terminal, with [`sbx upgrade self`](upgrade#upgrading-sbx-itself).

## Storage

**Storage** is about what `sbx` keeps on this machine for all your projects: where it is, how much of
the disk its [volume](storage) takes when it has one, and how much is free there.

**Measure what takes room** reads every file to tell the size of each part, of what is kept for each
project and of the home of each app, as [`sbx store`](store), [`sbx projects list`](projects#list)
and [`sbx app list`](app#listing-apps) do. It can take minutes, so it runs when you ask for it. You
can leave the page meanwhile, or stop it, and the page says how old the figures are.

The sizes are those of the files. Files can share what they hold and a volume compresses it, so the
sizes add up to more than the disk gives, and removing something can give back
[less than its size](store#how-the-sizes-are-counted).

### Free room

| Button | What it runs |
|---|---|
| **Check what can go** | [`sbx gc`](gc), for this project or, under **Everywhere**, with `--all` |
| **Merge identical files** | [`sbx gc --optimise`](gc#deduplication), in the same places |
| **Remove what is kept for it**, on a project | [`sbx projects rm`](projects#rm) |
| **Remove the *N* whose project is gone**, under the projects | [`sbx projects rm`](projects#rm), for all of them |
| **Check for unused tools**, on an app or on all of them | [`sbx app prune --stale`](app#dropping-stale-versions) |
| **See what it holds**, on an app, then **Remove** on one part of its home | [`sbx app show`](app#inspecting-an-app), then [`sbx app prune --drop`](app#taking-a-named-entry) |
| **Empty its home**, on an app | [`sbx app prune --reset`](app#resetting-an-app) |
| **Delete the app and its home**, on an app | [`sbx app rm --purge`](app#removing-an-app) |

A check reports what can go, and a button under that report then removes it, after a confirmation.
What can go is worked out again at that moment. Merging files, removing what is kept for a project
and deleting an app have no check: they start once you confirm.

The page shows what the command says, as it does for an upgrade. That report tells how much was freed
and what was left alone, such as the store of a project a session is using. Closing it measures again
what you had measured. A check can be stopped, but a removal goes on to its end.

- What is kept for a project includes the home its sandboxes write to, with the history and the
  logins of the apps that keep them [by project](../apps/home). The folder of the project is not touched.
- A project whose folder is gone may be on a disk that is not plugged in: check before you remove
  it.
- The project a session is using is not removed, and neither is the one of the top bar. When what is
  kept for a project changed since it was measured, nothing is removed, and the page says so.
- A tool is unused when neither the project of the top bar nor the global settings ask for it. One
  that another project alone asks for counts as unused, and is installed again there when needed.
- Removing a part of the home of an app takes it from every home the app has, and takes the tools
  that nothing asks for any more with it. The check names them all.
- An app is deleted with its home from its own page too, where **Delete** asks whether the home goes
  with the file. What the file of a project says of the app stays there.
- Nothing is taken from the home of an app while a session runs it.
- **Check what can go** gets the project ready first, as a launch does, which can download.
- The console frees room for one thing at a time, and not while a session is being started, an
  upgrade is under way or a [plugin](#plugins) or its store is being changed.

### The volume

The data can be kept in a [volume](storage): one file, compressed, that grows with what is written in
it. **A volume for the data** creates one and has `sbx` use it.

| Button | What it runs |
|---|---|
| **Create it** | [`sbx storage init`](storage#adopting-a-volume), with the file, the size and the label you give |
| **Move the data into it**, when the folder holds data | [`sbx storage migrate`](storage#adopting-a-volume) |
| **Use it**, when it holds none | [`sbx storage use`](storage#adopting-a-volume) |
| **Go back to a plain folder** | [`sbx storage unuse`](storage#releasing-it) |
| **Detach the volume** | [`sbx storage down`](storage#releasing-it) |
| **Mount the volume**, once it is detached | [`sbx storage up`](storage#mounting-is-automatic) |

- The data stays where it is while a session runs or a terminal of the page is open: stop them first.
- The page never passes `--force`. A volume that holds data already, or a folder whose data would be
  left behind, is refused, and is settled from a terminal.
- A session started in a terminal of the page never has a volume
  [adopted for it](storage#adopted-on-first-launch), as the first one of a terminal can: this console
  would not find it there. It is created here when you ask for it.
- Going back to a plain folder moves nothing: the volume keeps what it holds.
- Moving the data copies and checks all of it, which can take minutes. Until then the former folder
  is the one in use, and it is set aside afterwards, not deleted.
- With [`SBX_DATA_DIR`](../reference/environment-variables#sbx_data_dir) set, the console reads the
  folder it names and offers no volume.

A console reads the data from the place it finds when it starts. Once the data is somewhere else,
whether you moved it from the page or from a terminal, every page says so and the console refuses
what needs the data. Stop it with `Ctrl-C` where it runs, then run `sbx web` again. After a volume is
detached, mounting it is enough, unless this console was started while it was detached.

## Plugins

**Plugins** shows the [plugins](../plugins/) of this machine and the [signed
stores](../plugins/stores) they come from. They are kept for all your projects, in the directory the
page names.

**Installed** has a card for each, and says when a folder could not be read, since there may then be
plugins it does not show. A card says when its files changed since they were installed, when it
cannot run, and when its store lists another version. Opened, it tells where the plugin comes from
and all it may reach: the network, the programs it runs, the files and the variables it reads, and,
for a [broker](../plugins/broker) or a [signer](../plugins/signer), what it sees and whether it is
handed a credential. When the version its store lists may do more, the card and the store's list say
what, and **Take v…** asks before it goes on. When its files changed and its store still lists the
version you have, **Put its files back…** replaces them, and what the plugin kept stays.

**Install…** shows all that before it goes on, as [`sbx plugins store info`](plugins#stores) reads
it from the store, which runs nothing of the plugin.

Installing a plugin does not put it to use: a setting has to name it. **Plugin settings** in the
menu gives it the [values and the programs](../plugins/configuring) it asks for.

| Button | What it runs |
|---|---|
| **Install…**, on an entry of a store | [`sbx plugins store install`](plugins#stores) |
| **Install it**, under **A plugin in a folder** | [`sbx plugins install`](plugins#plugins) |
| **Take v…** or **Put its files back…**, on a plugin | [`sbx plugins upgrade`](plugins#keep-them-current), for that plugin |
| **Take the version the store lists for all *N*…**, under the plugins | [`sbx plugins upgrade`](plugins#keep-them-current), for all that differ and whose store has the key it had |
| **Remove** | [`sbx plugins rm`](plugins#plugins) |
| **Look for new versions**, on a store | [`sbx plugins store update`](plugins#stores) |
| **Change the key**, on a store | [`sbx plugins store rekey`](plugins#stores) |
| **Remove the store** | [`sbx plugins store rm`](plugins#stores) |
| **Sign it**, under **Sign a store of your own** | [`sbx plugins store publish`](plugins#publish-a-store-operator-side) |

- A store is asked for its versions when you press the button, and not when the page opens.
- A plugin becomes the version its store lists, which can be an earlier one than yours.
- Removing a plugin also removes what it kept, such as the login of one that signs in to a service.
  Removing a store leaves the plugins installed from it, without new versions until it is back.
- When two plugins claim the same scheme or the same name, none of them is used. The page names
  them, and you remove the one you do not want.
- The console does one of these at a time, and not while a session is being started, an upgrade is
  under way or room is being freed. Each goes on to its end, and a store that does not answer is
  given up after five minutes.

### The key of a store

A store is trusted by a key, and what counts is that you got it from somewhere the store does not
control. Give it with the address, and the store is added if it is signed by that key.

With no key, nothing is added: the page shows the key the store ships, for you to compare with the
one its author gives elsewhere. **Trust the key it ships** adds the store without that comparison. The
store is read again then, and may ship another key by that time: enter the one you compared to have no
other accepted. Its card shows the key that was kept, says that it is not confirmed, and has a field
for the one you obtain later, which [`sbx plugins store verify`](plugins#stores) compares.

A store that comes with another key than the one you trust is refused. When its author says that the
key changed, open **Its author changed the key** on the card of the store and enter the new one. The
page shows both keys before it changes anything, and the store keeps the key it had unless the new
one signs what it lists now. The page never takes the new key from the store itself, as
`sbx plugins store rekey --trust` does.

### Signing a store

**Sign a store of your own** lists the plugins of a folder and signs that list, so that others can
add the folder as a store once you publish it as a git repository. You give the folder, which holds
a `plugins` folder, and the file of the key.

- Before anything is written, the page tells the revision the store becomes, and whether the key is
  there already or a new one is made in that file. If either changed by the time you confirm, nothing
  is signed.
- The revision is the one after the last, unless you give another.
- Keep the key file, and keep it out of the folder and of any project: the page says so when it is in
  one of them.

## What stays in the terminal

| Command | What it does |
|---|---|
| [`sbx completion`](completion) | makes your shell complete the commands of `sbx` |
| [`sbx mise`](mise) | runs, in a sandbox, the `mise` command you type |
| [`sbx path`](path) | lists every directory `sbx` uses on this machine |
| [`sbx projects show`](projects) | tells what is built for one project, and what is not yet |
| [`sbx upgrade self`](upgrade#upgrading-sbx-itself) | replaces `sbx` itself |

So do some options of the verbs the page runs:

- the sizes each part [holds alone](store#what-each-subtree-holds-alone---shared), of `sbx store`;
- `--force`, of [`sbx storage`](storage), and `--trust`, of
  [`sbx plugins store rekey`](plugins#stores), which go past a check.

## Who can reach it

A loopback port is open to every program of the machine, so the console checks each request:

- The connection has to come from a program of the user who ran `sbx web`.
- The link carries a ticket that opens one session, once, within two minutes. Press Enter in the
  terminal for another. The session lasts as long as the command and belongs to that browser tab.
- The console answers at the exact address it printed, and to calls made by its own page, so a site
  open in the same browser cannot use it.
- That address is drawn at random for each run, among those of this machine that start with `127`. A
  browser keeps what a server left it by address and port, so a page another server had left there,
  one published by [`forward`](../networking/forward) for instance, could open in place of the
  console and take its ticket. What the browser keeps for the console, the theme you picked, is left
  behind with the address.

A session of yours can ask the console for one thing, to open its **Requests** page in your browser,
when you click a notification. It asks through a socket in sbx's
[data directory](../concepts/directory-layout), and is not given the link. A sandbox finds that
directory empty, and a connection made from inside one is refused.

Whoever has that session can change your configuration, approve a project, start a command in a
sandbox, run an upgrade, install a plugin and remove what `sbx` keeps, logins included, as you can
from a terminal. They can read what your sessions do, and the traffic of one that keeps it. They can
have your credentials read, and are told whether each is found, not its value.

The page checks the console too. Once `sbx web` ends, another program can listen at the address the
page was opened at. So when a connection fails, each time you come back to the tab, and before each
call it makes while the tab is hidden, the page sends neither what you type nor its session before
the console has proved that it is the one that opened it. Where something else answers, the session
ends there. A session that ends shows what you had not saved, for you to copy.

The page loads nothing from the network. A program that already runs as you, outside a sandbox, can
write your configuration or answer a request without the console, and the console does not protect
against it.

The connection has to be made on this machine and by your user. A relay that opens it as another
user, root included, is refused.

Under WSL2, open the link in a browser installed in the distribution, whose window WSLg shows on
the Windows desktop. A browser of Windows itself does not get there: WSL's relay carries what is
asked of the Windows `localhost` to `127.0.0.1` in the distribution, and the console listens at an
address of its own, drawn at each run.

Run in an ssh session, the console answers at `127.0.0.1`, where the browser of the other machine
reaches it through a tunnel to the same port, such as `ssh -L 4711:127.0.0.1:4711` for
`sbx web --port 4711`. The address is then the same at each run: give the console a port that
nothing else was opened at in that browser. Where it says that the request head is too large, clear
the cookies the browser keeps for `127.0.0.1`.

## See also

- [`sbx config`](config): the same settings from the terminal.
- [Ask mode](../networking/ask), [`sbx proc pending`](proc#pending) and [`sbx session`](session): the
  same answers and the same sessions, from the terminal.
- [Run an agent in the background](../how-to/background-agent): the same, from the terminal.
- [`sbx logs`](logs): what a session does, live or after it ended, from the terminal.
- [`sbx task`](task): the same tasks and the same runs, from the terminal.
- [`sbx test`](test), [`sbx secret check`](secret#check), [`sbx doctor`](doctor) and
  [`sbx search`](search): the same questions, from the terminal.
- [Upgrading toolchains](../housekeeping/upgrade): what each kind of package does on an upgrade.
- [Garbage collection](../housekeeping/gc): what takes room, and which command frees it.
- [`sbx plugins`](plugins): the same plugins and stores, from the terminal.
- [`sbx trust`](trust) and [the trust gate](../concepts/trust): what approving a project means.
- [Configuration overview](../configuration/): the layers, and every field.
