---
description: "Standing in front of a host socket the cage must use without ever holding it, under a contract that leaves sbx the socket."
---

# The broker type

A resolver answers *where a value comes from*. A **broker** answers *how the cage
uses a host resource without holding it*: the filtering ssh-agent
([`[ssh_agent]`](../configuration/ssh-agent)) is the first-party example, standing
between the cage and the user's own agent so a signature is possible and a key is
never handed over.

`type = "broker"` is the second plugin type, for protocols that will never justify
first-party code of their own. What makes it admissible is that the plugin holds
nothing:

- **sbx keeps the cage-facing socket, the connection to the host resource, the
  framing, the decision record and the timeouts.** The plugin speaks to `sbx`
  alone, over stdin and stdout, from a host-side cage with an empty network
  namespace. It sees frames and answers verdicts.
- **A broker plugin can therefore never grant more than binding the host socket
  into the cage would have granted.** That bound is the whole reason the type
  exists in this shape rather than as a plugin that owns the socket. It holds
  because the bound is enforced on both sides: sbx keeps the resource, and the
  plugin's own `[sandbox]` grant may name only regular files, so a manifest
  cannot reach a *second* host socket past the one it is fenced in front of.

```toml
name = "gpg-agent"
type = "broker"                    # no `scheme`: a broker claims no ref namespace
exec = "bin/broker"

[broker]
cage_env  = ["MYTOOL_SOCK"]        # cage variables pointed at the socket sbx places
cage_env_dir = []                  # …or at the directory holding it (libpq's PGHOST)
socket_name  = "agent.sock"        # the file name inside it; the directory is sbx's
at_host_path = false               # true = stand at the host resource's own address instead
framing   = "line"                 # `line`, `length-u32-be` or `pgwire`
max_frame = 2048                   # the largest frame sbx reads on this channel
host_deadline = 30                 # seconds sbx waits on the host resource for one exchange
deny_frame = [5]                   # optional: a refusal frame that needs no request context
uses_secret = true                 # may be handed a marker standing in for a credential
host_greets = true                 # the host speaks first, before the cage asks anything
inspect_replies = true             # also rule on what the host resource answers
```

The rules a broker manifest is held to. All but the last are refused at load rather than at
launch:

- **`network` and `state` are refused.** `sbx` opens the connection for the
  plugin, so network reach on the component brokering a credential would be an
  exfiltration path for that credential. A broker holds nothing across runs.
- **The manifest does not name where the socket lands.** `sbx` picks the location,
  for the reason `state` is a boolean and never a path, and sets every name in
  `cage_env` to it. A protocol whose clients compute the path themselves says so
  with `at_host_path`, and the socket is then stood at the address of the resource
  it fences: the one the config named, still never one the manifest chose.
- **`cage_env` and `cage_env_dir` may take none of the
  [reserved names](../configuration/env#the-reserved-names).** A broker points a client at its
  socket; names like `LD_PRELOAD` or `PATH` load code in the cage instead. The variables sbx sets
  itself to point the cage at a channel of its own are refused too
  (`SSH_AUTH_SOCK`, `PULSE_SERVER`, `DBUS_SESSION_BUS_ADDRESS`, `WAYLAND_DISPLAY`,
  `XDG_RUNTIME_DIR`): a broker that took one would stand in for that channel.
  Every name must be valid, and each named once across `cage_env` and
  `cage_env_dir`. At least one of `cage_env`, `cage_env_dir` or `at_host_path` is required: a
  socket nothing points at serves no one.
  `socket_name` defaults to `<plugin>.sock`: a file name only, never a path (empty,
  `/`, `.`, `..` and control characters refused, the default included), and at most
  100 bytes, so a socket path can still hold a directory. Without `at_host_path` that
  directory is `/tmp/sbx-broker-<plugin>`, and the whole path must fit the 107 bytes a client
  can connect to. The plugin's own `name` is held
  to the same rule whatever `socket_name` says, since it names the broker's sockets too.
- **`framing` is a closed set** implemented in `sbx`: `length-u32-be` (a four-byte
  big-endian length, then the body, which carries the protocol's own type byte),
  `line` (one message per line, the newline being the boundary rather than part of the
  message), and `pgwire` (PostgreSQL's: a type byte, then a length that **counts itself**,
  except for the startup packet which has no type byte at all, so the reader is stateful). A plugin handed an uncut stream would be the broker rather than rule on its
  messages. An over-long frame is an error, never a truncation. Both `framing` and
  `max_frame` are required: `max_frame` is positive and at most 256 KiB.
- **`uses_secret` is what lets a broker place a credential it never sees.** The plugin is
  handed a random marker and `sbx` substitutes the value on the way to the host resource;
  see [`[broker]`](../configuration/broker#placing-a-credential-the-cage-does-not-have).
  Declared here rather than only in the config, because which plugin may be handed one is a
  property of the code that was installed and reviewed.
- **`host_deadline` is how long the protocol may take, not how long the machine takes.** A
  deadline exists so a wedged resource cannot wedge the cage: it holds a thread, a plugin
  process and two connections while it waits. Thirty seconds suits a resource answering at
  machine speed and is wrong for one that stops to **ask a person**: a gpg-agent opening a
  pinentry answers when the human does. A manifest raises it up to ten minutes; past that,
  whatever is on the other side is wedged rather than thinking. The default is 30 seconds;
  zero, negative and above-600 values are refused at load. It covers what sbx writes to the
  resource during an exchange as well as what it reads. Connecting to the resource is bounded
  apart, at 30 seconds or this deadline where it is shorter, so a raised deadline does not let a
  resource that stopped accepting hold a connection.
- **`host_greets` and multi-message answers both need `inspect_replies`.** A protocol
  whose reply is a run of messages needs the plugin to say where the run ends, and a
  greeting is a frame from the host that must not reach the cage unseen.
- **So does a `query`.** The answer a plugin asks the host for is read by the plugin, so a
  manifest without `inspect_replies` has its plugin refused a query, and the frame it was
  deciding with it, as it is never shown a reply. Under `pgwire` a query is refused the same
  way while the plugin decides the startup packet: the host resource reads the first message
  it receives as that packet, so nothing can be asked of it before.

`deny_frame` is optional because it does not generalise: it fits a protocol whose
refusal is the same whatever was refused, and a protocol whose refusal must echo a
request id has none. The refusal that always works is closing the connection.
When present it must be non-empty, fit within `max_frame`, and hold bytes (`0-255`)
only. It is the message body, framed by sbx for the wire, so under `line` framing it
may not hold a newline.

:::note What a broker plugin does not reach
A broker plugin is given no `scheme`, so nothing a secret's `from` names routes to it,
and it may not declare `brokers` of its own: a fence behind a fence is a chain nothing
bounds. It also cannot be handed a credential unless its manifest says `uses_secret`,
and what it is handed then is a marker, never the value.
:::

The rest of `[sandbox]` is declared exactly as it is on a resolver, because one function
builds all three cages from it: `programs`, `allow_paths`, `mask_paths`, `allow_env` and
`allow_env_paths` reach the same places, and `sbx plugins info <name>` shows them on a
broker's page with each declared program resolved against this host's `PATH`.

One rule is narrower here than on a resolver, and it is the one that keeps the bound
above true. A path a broker grants, whether written in `allow_paths` or reached through
`allow_env_paths`, must be a **regular file**. A socket, a FIFO and a directory are each
refused, naming the entry, before the cage is built:

```
sbx: refusing to run the `gpg-agent` plugin: a broker plugin's `allow_paths` entry
`/run/user/1000/gnupg` is a directory, and only a regular file may be bound into this
cage — a socket carries in both directions whatever the mount is read-only, and a
directory grants every socket inside it
```

Read-only is a rule about writing to a filesystem: it does not narrow what a connected
socket carries, which is the premise the `brokers` grant itself rests on. A directory is
that same grant one level up, since an agent socket is one entry inside one. What is left
is what the field is for on this type: a configuration or data file the plugin reads.

## The conversation

`sbx` starts one plugin process per connection the cage opens, and talks to it in JSON, one object
per line: what `sbx` writes arrives on the plugin's stdin, and each answer is one line on its
stdout. Flush after every line. A field `sbx` does not know refuses the answer, so a misspelled
name is an error rather than a silence.

The handshake comes first, before `sbx` contacts the host resource:

```json
{"v": 1, "broker": "gpg-agent", "allow": ["decrypt"], "inspect_replies": true}
```

| Field | Meaning |
|---|---|
| `v` | the protocol version. A plugin that does not speak it declines |
| `broker` | the plugin's own name |
| `allow` | the policy the config declared, whose words are the plugin's to define |
| `inspect_replies` | what the manifest declared |
| `secret_marker` | present when the config gives this broker a credential: the text to write where the value belongs |

The plugin accepts with `{"ok": true}`, or declines with
`{"ok": false, "error": "<why>"}`, which refuses the connection.

A plugin that ends without answering, at the handshake or later, is reported with the last line of
its **stderr**, in the warning `sbx` prints on your terminal and in the
[`broker` feed](../cli/logs#the-two-plugin-feeds). The sandbox is given none of it. Nothing else
of that stream is shown, so print there why the program stops, and never what it relays.

Then `sbx` asks about one frame at a time, and waits for its verdict:

```json
{"seq": 1, "dir": "up", "data": "474554494e464f"}
```

| Field | Meaning |
|---|---|
| `seq` | the exchange, `1` for the cage's first message. The greeting of a `host_greets` protocol is `0`. Every question of one exchange carries the same number |
| `dir` | `up`, a frame from the cage; `down`, a frame from the host resource; `query-reply`, the answer to a query the plugin asked |
| `data` | the frame, without its framing, in lowercase hexadecimal |

The answer repeats `seq` and names a `verdict`:

```json
{"seq": 1, "verdict": "forward", "label": "GETINFO"}
```

| `verdict` | `data` | What `sbx` does |
|---|---|---|
| `forward` | optional | sends the frame on as it stands, or `data` in its place |
| `reply` | required | answers the cage with `data`, and never contacts the host resource. On a `down` frame, gives the cage `data` in its place |
| `deny` | optional | refuses. The cage gets `data`, else the manifest's `deny_frame`, else a closed connection |
| `query` | required | puts `data` to the host resource and asks the plugin again, with its answer as a `query-reply`. Not available on a `down` frame |

Three fields are optional:

- `label` is the plugin's own account of the decision, shown in the
  [`broker` feed](../cli/logs#the-two-plugin-feeds);
- `more`, on a `down` frame, says the host resource has not finished answering, so `sbx` reads
  another frame and asks about it. It is `false` when absent;
- `expect_reply`, on a forwarded `up` frame, is `false` for a message the host resource answers with
  nothing. It is `true` when absent.

Every bound below refuses rather than truncates:

- ten seconds to answer, for the handshake and for each question;
- `max_frame` for the bytes `data` stands for, which may not be empty;
- four queries for one frame;
- 1024 frames, and 4 MiB, for the host resource's answer to one exchange.

An answer that is late, malformed, or numbered for another exchange refuses the frame and ends the
connection.

## See also

- [`[broker]`](../configuration/broker): binding a broker to a host resource, and the
  config side of everything above.
- [The `plugin.toml` manifest](manifest): the `[sandbox]` grant a broker shares with the
  other two types.
