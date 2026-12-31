---
sidebar_label: "[notify]"
description: "Being told when something was blocked, or waits for your answer: neither shows by itself."
---

# `[notify]`: being told when something was blocked, or waits for you

```toml
notify = "always"        # off | once | always: the short form, one mode for everything

# or, per event:
[notify]
mode = "once"
[notify.events]
network = "always"       # every blocked request
proc    = "once"         # the first of each blocked program
task    = "off"          # never
```

See also: [`[network]`](network) · [`[proc]`](proc) · [Declared operations](../tasks/) ·
[Observability lenses](../concepts/observability) · [One-shot overrides](overrides#--notify-how-loudly-one-launch-speaks).

A refusal is invisible by design. When the network policy turns a request down, the agent gets a
`403` it is under no obligation to mention; when the exec policy stops a program, the `execve`
simply fails. The boundary did its job and **you** heard nothing: which reads exactly like a
boundary that never bit, right up until you spend an afternoon debugging an agent that "just does
not work".

A question is as quiet. Under `mode = "ask"` a request or a program
[waits for your answer](#what-waits-for-your-answer), and the agent stands still until you give it.

`[notify]` is what closes that gap: sbx tells you, on your desktop, what it refused and why, and what
waits for you.

## Where the notification goes

A desktop notification on your session bus (`org.freedesktop.Notifications`): the same daemon every
other application on your desktop uses. It is raised by **sbx itself**, host-side, not from inside
the cage: this is unrelated to [`dbus = true`](dbus), grants the sandbox nothing, and means an
in-cage agent can neither forge an "sbx blocked …" notification nor dismiss one that names it.

With no session bus to reach, over `ssh`, on a headless host, from `cron`, sbx says so once and
falls back to a line on stderr. Two hosts answer elsewhere instead, keeping the stderr line as
well: under WSL the announcement is a Windows toast, and in a Lima guest on macOS a note in
Notification Center; see [Installation](../getting-started/installation). A notification is always best-effort: a launch never fails because
one could not be delivered.

## What it looks like

Each notification is signed with the sbx mark, so a refusal is recognisable before it is read. A
notification daemon opens the icon file itself, in its own process, so the mark is written into
sbx's data directory (`sbx.png` and `sbx-dark.png`, beside the store) and named to the daemon by
path. It is written once and left alone unless the mark itself changes.

In a Lima guest on macOS the mark is the icon of a small application the installer builds on the
Mac, `sbx.app`, which Notification Center shows every note under. An application has one icon, so
there the mark does not follow the dark appearance. macOS asks, at the first note, whether sbx may
notify; until it is allowed, nothing is shown, and the stderr line is still printed.

The two files are the same drawing in the two fills it comes in, one for a light desktop and one
for a dark one. Which is sent is decided per notification, from the desktop portal's appearance
setting, so switching your desktop between light and dark is followed rather than fixed at launch.
A desktop with no portal, or one that does not answer, gets the light one. A data directory that
cannot be written falls back to the theme's own warning icon: the refusal is still announced, and
still reads as a warning.

## Which sandbox it came from

Every notification names its session as the **sending application**, on the line a desktop shows
beside the icon:

```
sbx · kiro@ops-cli[48213]
  Blocked: api.example.com:443
  no rule in the network policy allows this host · allow it: sbx net allow api.example.com --app kiro
```

- `kiro`, the app, when the launch is one (absent for a bare `sbx run`);
- `ops-cli`: the project's directory name;
- `48213`, the launching sbx **pid**, the same one [`sbx session ls`](../cli/session) lists and
  that [`sbx session attach`](../cli/session#attach) and [`sbx session stop`](../cli/session#stop) take.

On a Mac this line is the note's subtitle. Under WSL a toast shows PowerShell as its sender and does
not name the session: the stderr line printed with it does.

It names the application rather than riding the summary because a desktop **truncates the summary
to one line** and shows the application name whole. With two or three sandboxes running at once,
"which one was that?" is the first question a toast has to answer, and putting the answer in the
summary meant it was the first thing cut off. The pid is what makes it actionable: from the toast
you can go straight to `sbx session attach <pid>` or `sbx net logs` for that session.

The project's **full path** is deliberately not there, no toast is wide enough, and lives in
`sbx session ls`.

For the same reason, the summary leads with **what was refused**, the host or the path or the task,
rather than with a sentence describing it. What a truncation takes away is then the tail of a long
host name and not the fact that a refusal happened at all. Which lens refused is carried by the body
and by the shape of the subject itself.

Falling back to stderr keeps the session, since a terminal has no application line to carry it:

```
sbx: warning: kiro@ops-cli[48213]: Blocked: api.example.com:443: no rule in the network policy allows this host · allow it: sbx net allow api.example.com --app kiro
```

The end of a session waits for what it still has to show, so that a refusal of its last moments
reaches you too. A session that announced nothing waits for nothing. Past two seconds it says that
it is waiting, and on a desktop that never answers it gives up after about a minute. Ctrl+C ends the
wait, and so does `sbx session stop` once its time is up: what was not shown by then is lost.

## Modes

| Mode | What you get |
|---|---|
| `off` | nothing. The refusal still happens and is still recorded: `sbx net logs`, `sbx proc logs`. What waits still waits: `sbx net pending`, `sbx proc pending` |
| `once` | the **first** occurrence of each distinct problem, then silence for that one |
| `always` (default) | every occurrence, a repeat **revises** the notification already on screen rather than adding one |

`always` is the default because the cost of a repeat is not a second toast: it updates the first
one in place. So what you get over `once` is a problem that keeps saying it is still happening,
not a desktop to clear. Switch to `once` if you would rather each problem be stated exactly once
and never again.

Under WSL and in a Lima guest on macOS a repeat cannot revise what is on screen: Windows and the Mac
give no way to name an earlier notification, so each repeat is a new one. A ceiling holds them back.
At most four toasts are on their way to Windows at once, and at most 32 notes wait for the Mac, which
shows a few at a time. A refusal past the ceiling is on stderr alone. There, `once` or
`repeat_after` is what keeps a retrying agent quiet.

### Spacing repeats out: `repeat_after`

Revising a toast is free, but an agent retrying for an hour keeps putting that toast back in front
of you, and *that* is the spam. A quiet period turns "every occurrence" into "at most once per
period, per problem":

```toml
[notify]
mode = "always"
repeat_after = "5m"      # this problem stays quiet for 5 minutes after being announced
```

Durations are `"90s"`, `"5m"`, `"2h"`, always quoted (`"90"` is seconds). The clock restarts from
each announcement, and it is **per problem**: one host being held back never delays another's first
notification. `once` ignores it (that mode never repeats at all) and says so with a warning, and a
malformed duration keeps whatever period was already in effect rather than falling back to
announcing everything. A `repeat_after` with no event on `always` (a bare mode or a per-event table
that never says `always`) is likewise warned about and without effect: a period is meaningless where
nothing ever repeats. A table without a `mode` inherits per event from the parent layer instead of
resetting everything to the default.

### What `once` counts as "the same problem"

The identity is **the event, the subject, and the reason**. So:

- `api.example.com:443` refused two hundred times because nothing allows it → **one** notification;
- the same host later refused by an explicit `deny` rule → **a new** notification, because it is a
  different problem with a different fix;
- three different hosts refused → three notifications.

That memory lives in RAM for the session and is **never written to disk**. Start a new session and
you are told again, deliberately: a refusal you dismissed yesterday can mean something new today.

This is what makes `always` affordable as the default: an agent retrying a blocked host in a loop
leaves you **one** notification being revised, not two hundred to dismiss. Under `once`, that same
loop is announced a single time and then never mentioned again, even while it continues.

## Events

Each event but the last is named after **the config section that governs the refusal**, so the name
also tells you where to go and change it. `ask` is named after the mode that makes something wait.

| Event | Section | Fires when |
|---|---|---|
| `network` | [`[network]`](network) | a request is refused, by a `deny` rule, because nothing allowed the host, because the method is not permitted, or by a security guard (a credential on its way out, an SSRF target) |
| `proc` | [`[proc]`](proc) | a program is stopped before it runs |
| `ssh_agent` | [`[ssh_agent]`](ssh-agent) | a request for a key is refused |
| `task` | [`[task]`](task) | an invocation is refused |
| `trust` | [trust gate](../concepts/trust) | a security field is dropped because the config declaring it is not trusted |
| `ask` | [`[network]`](../networking/ask) and [`[proc]`](proc), under `mode = "ask"` | a request or a program [waits for your answer](#what-waits-for-your-answer) |

An `events` **list** narrows which events speak at all: everything unnamed goes quiet:

```toml
[notify]
mode = "always"
events = ["network"]     # blocked requests only, everything else silent
```

An `events` **table** sets a mode per event and leaves the rest on the table's `mode`:

```toml
[notify]
mode = "once"
[notify.events]
network = "always"       # this one, every time
trust   = "off"          # never this one
```

A misspelled event name is **named in a warning**, not passed over: otherwise a typo would silently
mean "never told about this", which is the exact failure this field exists to prevent.

## What waits for your answer

Under [`[network] mode = "ask"`](../networking/ask) a request no rule decides waits for you, and so
does a program under [`[proc] mode = "ask"`](proc). The notification names what waits, how long it has,
and the command that lists it:

```
sbx · kiro@ops-cli[48213]
  Waiting: api.example.com:443
  the request waits for your answer · answer it: sbx net pending
```

```
sbx · kiro@ops-cli[48213]
  Waiting: /usr/bin/curl
  the program waits for your answer, and is refused after 2m · answer it: sbx proc pending
```

[`sbx net pending`](../cli/net#sbx-net-pending) and [`sbx proc pending`](../cli/proc#pending) list
everything that waits, each with the id its answer takes. The **Requests** page of
[`sbx web`](../cli/web#requests) answers both.

**A click on the notification opens that page** while `sbx web` runs on the same desktop, started
with `--no-open` or not. The console opens it in your browser, in a tab of its own, and it lists what
waits in every session. A session never starts a console: with none running, the notification takes
no click, and neither does it on a desktop that reports none. Nothing on it allows or denies: what is
asked is to be read whole first.

- **One notification stands for one host or one program**, however many requests wait on it: under
  `always` the next one brings it back. Under `once` a host or a program announced before is not
  announced when it asks again, and `repeat_after` holds that back for its period, while the
  request waits all the same. Give the event its own mode if you want `once` for refusals alone:
  `[notify.events] ask = "always"`.
- **It leaves the screen once you have answered**, wherever you did, once the program that asked was
  killed or interrupted, or when the command of the session ends. One whose time ran out stays: it is
  what tells you, when you come back, that something was asked and refused. A Windows toast and a
  note on a Mac stay until you dismiss them. So does what a session had on screen when it was
  killed. A click on what is left by a session that is over does nothing.
- **On stderr, a request already has its [notice](../networking/ask)**, which `ask_notice = false`
  silences, so the notification adds no line there: not on a host with no desktop, nor beside a
  Windows toast or a note on a Mac. `ask_notice` does not silence the desktop. A program has no such
  notice, and its announcement falls back to stderr like a refusal's.
- **One refused because too many already wait** is not announced: it waits for nobody. Neither is a
  program that is not there, which is what a lookup by name meets in each `PATH` entry before the
  one that holds the program.

## What is *not* notified

- **A file the cage cannot reach.** The sandbox blocks files structurally: an unbound path simply
  does not exist inside the cage, a read-only bind refuses a write, and the kernel answers those
  *inside* the mount namespace. No call reaches sbx, so there is nothing to report. Same for a
  syscall the mandatory [seccomp](seccomp) filter refuses: the kernel returns the errno directly.
  What sbx can announce is what sbx itself decided.
- **A `mute`d request.** A [`mute`](network) (`dontaudit`) rule says "stop telling me about this
  one"; honouring that for the log while still raising a toast would defeat the point.
- **An `ask` that ended in a refusal.** You refused it, or it timed out with nobody answering: what
  was said when the request parked stands for the announcement. A request refused
  because too many were already parked is not announced either, and prints no notice:
  `sbx net logs` shows it. With [`ask_notice = false`](../networking/ask) there is no notice, and a
  refused network `ask` is announced like any other refusal. A refused [`[proc]`](proc) `ask` never
  is.
- **Anything past 1024 distinct problems in one session.** Which problem a notification is
  about includes its subject, and the subject is chosen by the code in the cage: a loop reaching for
  a thousand different hostnames is a thousand different problems, under `once` exactly as under
  `always`, because a problem never seen before is not a repeat. A session therefore announces at
  most 1024 distinct problems and says at the end how many more it stopped announcing. The
  cap is on the announcing only, but the logs have one of their own: `sbx net logs` and
  `sbx proc logs` keep the last 1000 events of a session and say how many older ones they lost. A
  flood can therefore push an earlier refusal out of both. [`[observe] record`](observe) keeps the
  events on disk.

## When a fix is suggested

A notification for a host that **nothing allowed** carries the copy-paste command that allows it
(`sbx net allow <host>`, scoped to the app when the launch is an `sbx app`), the same one the
[refusal's body](network#when-a-host-is-refused) offers the agent. A `trust` one carries
`sbx trust`.

A refusal on a **security** ground never does: not for an explicit `deny` rule you wrote, and not
for a credential leak or an SSRF target. Telling you to allow a request that was stopped *because it
was carrying your token out of the cage* would be advice that opens the hole the guard just closed.

## Trust

`[notify]` is a **security field**: honored from the global config or a trusted project, dropped
(with a warning) from an untrusted one. A `.sbx.toml` able to silence these notifications could hide
precisely what the boundary exists to surface, and would do so from the side the boundary exists to
contain. Set it globally (trusted by its location) and it applies everywhere.

It can also be set per app ([`[app.<name>.notify]`](apps)); an app's policy replaces the
baseline's for that app. That matters because how much an app's refusals are worth hearing is a
property of the app: a browser profile refused on every third-party asset it loads is noise, while
the same refusal from a coding agent is the signal.

## One launch at a time

`--notify <off|once|always>` (or `SBX_NOTIFY`) sets one mode for every event, for a single launch,
beating both the config and an app's own policy: see [overrides](overrides):

```bash
sbx run --notify off -- ./nightly-batch      # read the refusals in the log instead
sbx app run agent --notify always            # watch this one closely
```

A mistyped mode is a hard error rather than a fall back to the baseline: the fallback could run the
launch quieter than you asked for.

The flag sets one mode for every event and nothing else, so a configured `repeat_after` survives it, `--notify always` over a config with `repeat_after = "5m"` announces every event, still no more
often than every five minutes. To change the period, or to refine a single event, use a `--config`
blob's `[notify]` table (and put the mode in that same blob, since the typed flag would replace it).

## Seeing the effective policy

```console
$ sbx config show
  notify: always (default)
```

When the events differ, each is listed with its own mode. `sbx config show --app <name>` shows the
app's effective policy and whether it is the app's own, inherited from a config layer, or
sbx's default (which is folded out of that view unless `--details` asks for it).

## Related

- [`[network]`](network): the egress policy, and `sbx net logs` for the full record
- [`[proc]`](proc): the exec policy, and `sbx proc logs`
- [trust](../concepts/trust): why an untrusted project cannot set this
