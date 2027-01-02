// The console's page. It draws a form from the catalogue of settings, keeps what was changed as
// plain values, and asks the server what writing them would do. Whatever comes from a file is put
// in the page as text, never as markup.

const $ = (selector, within = document) => within.querySelector(selector);

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) el.addEventListener(name.slice(2), value);
    else if (name === "class") el.className = value;
    else if (name === "value") el.value = value;
    else if (name === "checked" || name === "open") el[name] = value;
    else el.setAttribute(name, value === true ? "" : value);
  }
  el.append(...kids.flat(Infinity).filter((kid) => kid !== undefined && kid !== null && kid !== false)
    .map((kid) => (kid instanceof Node ? kid : visible(String(kid)))));
  return el;
}

/** Text as a person is to read it: a character that would hide, or reorder what is around it, is
 * written out. A field holds the text as it is, since it is edited there. */
function visible(text) {
  return text.replace(/[^\P{Cc}\t\n]|[\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/gu, (c) => `\\u{${c.codePointAt(0).toString(16).padStart(4, "0")}}`);
}

const isTable = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const same = (a, b) => {
  if (a === b) return true;
  if (Array.isArray(a)) return Array.isArray(b) && a.length === b.length && a.every((v, i) => same(v, b[i]));
  if (!isTable(a) || !isTable(b)) return false;
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => key in b && same(a[key], b[key]));
};
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
let serial = 0;
const freshId = () => `c${++serial}`;

/** Have `box` hold `kids`, unless it does already: what a screen reader reads out as it changes is
 * read out once. */
function say(box, ...kids) {
  const next = [...h("div", {}, ...kids).childNodes];
  const same = next.length === box.childNodes.length && next.every((kid, i) => kid.isEqualNode(box.childNodes[i]));
  if (!same) box.replaceChildren(...next);
}

// ---------------------------------------------------------------- the server

let token = sessionStorage.getItem("sbx-session");

/** Aborted when the page is replaced by another, for what it waits for then. */
let left = new AbortController();

/** How many times this page had to wonder whether the console is still what answers, and how many it
 * had when that was last proved. The address of a console that has ended is free for any program: one
 * that listens there is given nothing, the token no more than what is typed. */
let doubts = 0;
let proved = 0;
const doubt = () => { doubts += 1; };
// A page nobody looks at asks for little, and may not have seen the console end. This comes before
// what else these two have done, which asks the console.
document.addEventListener("visibilitychange", doubt);
addEventListener("focus", doubt);

/** How long the console is given to say what runs, or to prove what it is: far more than it takes.
 * What it does for a person has no such end, for it may be long. */
const ANSWERS_WITHIN = 10000;

/** Send `body` to `name`, with `headers`, and give what came back. */
async function post(name, body, headers, signal) {
  try {
    const answer = await fetch(`/api/${name}`, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body), signal });
    return { status: answer.status, ok: answer.ok, data: await answer.json() };
  } catch (e) {
    const late = e.name === "TimeoutError";
    if (signal?.aborted && !late) throw e;
    doubt();
    throw Object.assign(new Error(late ? "The console does not answer. It may be suspended in the terminal it runs in, or stuck." : "The console has stopped. Run `sbx web` again and open its link."), { lost: true });
  }
}

/** Have what answers prove that it is the console this page was opened by, or end the session. */
async function prove() {
  const asked = doubts;
  if (!sessionStorage.getItem("sbx-proof") || !crypto.subtle) return endSession("This browser cannot check that the console is still what answers here, so the page keeps no session once you leave it. Open a new link, in another browser if you can.");
  const nonce = [...crypto.getRandomValues(new Uint8Array(32))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const { data } = await post("proof", { nonce }, {}, AbortSignal.timeout(ANSWERS_WITHIN));
  if (await isProof(data?.proof, nonce)) proved = asked;
  else endSession("The console this page was opened by has ended, and something else answers at its address. Run `sbx web` again and open its link.");
}
/** Whether `proof` is the one the console gives for `nonce`. */
async function isProof(proof, nonce) {
  if (!/^[0-9a-f]{64}$/.test(proof)) return false;
  const bytes = (text) => new TextEncoder().encode(text);
  const key = await crypto.subtle.importKey("raw", bytes(sessionStorage.getItem("sbx-proof")), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  return crypto.subtle.verify("HMAC", key, Uint8Array.from(proof.match(/../g), (byte) => parseInt(byte, 16)), bytes(`sbx web proof\0${nonce}`));
}
let proving;

/** Ask the console `name`, until `signal` is aborted. */
async function call(name, body, signal) {
  // Nobody comes back to a page that is hidden, and what answers it may change between two calls.
  if (document.hidden) doubt();
  while (token && proved !== doubts) await (proving ??= prove().finally(() => { proving = undefined; }));
  if (!token) throw new Error("This page is not connected to the console any more.");
  const { status, ok, data } = await post(name, body, { Authorization: `Bearer ${token}` }, signal);
  if (status === 401) endSession(data.error);
  if (!ok) throw Object.assign(new Error(data.error), { status });
  return data;
}

/** Ask the console nothing more, and say why. What was changed and is in no file is kept to be read:
 * a new link opens a page that knows nothing of it. */
function endSession(why) {
  if (!token) return;
  const unsaved = [...drafts.values()].filter((draft) => draft.touched);
  if (!unsaved.length) drafts.clear();
  delete document.documentElement.dataset.full;
  showSignIn(why, unsaved);
}

function showSignIn(why, unsaved = []) {
  token = null;
  for (const kept of ["sbx-session", "sbx-proof"]) sessionStorage.removeItem(kept);
  document.body.replaceChildren(
    h("main", { class: "signin" },
      h("img", { src: "/mark.svg", alt: "" }),
      h("h1", {}, "Open the console from your terminal"),
      h("p", {}, coded(why ?? "The console is opened by the link `sbx web` prints.")),
      h("p", { class: "help" }, "In the terminal where ", h("code", {}, "sbx web"), " runs, press Enter to print a new link, or run it again, then open the link."),
      unsaved.length > 0 && h("section", {}, h("h2", {}, "What you had not saved"),
        h("p", {}, "It is in this tab alone. Copy it before you close the tab, or open the link in it."),
        unsaved.map((draft) => { const id = freshId(); return [h("label", { for: id }, h("code", {}, draft.file.path)), h("textarea", { id, class: "mono", readonly: true, spellcheck: "false", rows: 12, value: unsavedText(draft) })]; }))),
  );
}

/** What `draft` holds that its file does not: the whole text where this page has it, or else each
 * setting that was changed. */
function unsavedText({ asText, told: isTold, outcome, laidOn, value, file, saved }) {
  if (asText !== undefined) return asText;
  // What was told of a change that is saved says nothing of the ones made since.
  if (!saved && isTold && outcome?.text) return outcome.text;
  const was = (saved ? saved.value : file.value) ?? {};
  return [!saved && laidOn, "# Changed and not saved", ...changesOf(was, value)].filter(Boolean).join("\n");
}
/** Each setting that is not the same in two tables, as a line of its own. */
function changesOf(was, now, path = []) {
  return [...new Set([...Object.keys(was), ...Object.keys(now)])].flatMap((key) => {
    if (same(was[key], now[key])) return [];
    const at = [...path, /^[\w-]+$/.test(key) ? key : JSON.stringify(key)];
    if (isTable(now[key]) && (was[key] === undefined || isTable(was[key]))) return changesOf(was[key] ?? {}, now[key], at);
    return [now[key] === undefined ? `# removed: ${at.join(".")}` : `${at.join(".")} = ${JSON.stringify(now[key])}`];
  });
}

// ---------------------------------------------------------------- what is being edited

let catalogue;
let overview;
let project = sessionStorage.getItem("sbx-project");
let route = { page: "home" };

/** The files with something unsaved or already read, by target. */
const drafts = new Map();
const keyOf = (target) => `${target.kind}/${target.name ?? ""}`;

/** One config file: what the server read of it, and what the page would write. */
class Draft {
  constructor(target) {
    this.target = target;
  }

  async load() {
    this.file = await call("document", { project, target: this.target });
    this.saved = undefined;
    this.drop();
    this.outcome = undefined;
    this.problem = undefined;
    this.told = true;
    return this;
  }

  /** Whether something here is in no file. What was just saved, and is not read again yet, is. */
  get touched() {
    if (this.saved) return this.asText !== this.saved.asText || !same(this.value, this.saved.value);
    return this.asText !== undefined
      ? this.asText !== this.file.text
      : this.laidOn !== undefined || !same(this.value, this.file.value ?? {});
  }

  set(value) {
    this.value = value;
    this.changed();
  }

  changed() {
    this.told = false;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.preview(), 180);
    drawMarks();
  }

  /** Read the file again. What was changed here is kept, on the file as it is now when it holds what
   * it held, and is told as refused when it does not. */
  async look() {
    const now = await call("document", { project, target: this.target });
    const { file, saved, touched: kept } = this;
    if (!saved && now.base === file.base && now.trust === file.trust) return;
    this.saved = undefined;
    // What was changed since a save was so on what it wrote.
    const follows = now.text === saved?.text;
    if (!kept || now.base === file.base || follows) this.file = now;
    if (!kept) this.drop();
    else if (follows) this.laidOn = undefined;
    await this.preview();
  }

  /** Have the outcome be the one of the last change, whatever came while it was asked for. */
  async settle() {
    while (!this.told) await this.preview();
  }

  /** Take the file's own values back. */
  drop() {
    this.value = this.file.value ?? {};
    this.laidOn = undefined;
    this.asText = this.file.value === null ? this.file.text : undefined;
  }

  async preview() {
    clearTimeout(this.timer);
    const turn = (this.turn = (this.turn ?? 0) + 1);
    this.told = false;
    if (this.saved) {
      this.told = true;
      return drawFile();
    }
    if (!this.touched) {
      this.outcome = this.problem = undefined;
      this.told = true;
      return drawFile();
    }
    const edit = { project, target: this.target, base: this.file.base };
    if (this.asText !== undefined) edit.text = this.asText;
    else Object.assign(edit, { value: this.value, text: this.laidOn });
    try {
      const outcome = await call("preview", edit);
      if (turn !== this.turn) return;
      this.outcome = outcome;
      this.problem = undefined;
    } catch (e) {
      if (turn !== this.turn) return;
      this.outcome = undefined;
      this.problem = e;
    }
    this.told = true;
    drawFile();
  }
}

/** Have the file of `target` be held as it is now, with what was changed in it. */
async function draftOf(target) {
  const [key, of] = [keyOf(target), project];
  if (!drafts.has(key)) {
    const draft = await new Draft(target).load();
    // The page has turned to another project, whose file this is not.
    if (of !== project && target.kind === "project") return;
    if (!drafts.has(key)) {
      drafts.set(key, draft);
      return;
    }
    // Another look came first. Which of the two was asked last is not known, and the one that is
    // held may have been changed.
  }
  await drafts.get(key).look();
}

/** Where the settings of a scope live: a file, a place in it, and the kind of table found there. */
function placeOf(scope) {
  switch (scope.kind) {
    case "global": return { target: { kind: "global" }, path: [], type: "RawConfig" };
    case "app": return { target: { kind: "app", name: scope.name }, path: [], type: "RawApp" };
    case "bundle": return { target: { kind: "bundle", name: scope.name }, path: [], type: "RawBundle" };
    case "group": return { target: { kind: "group", name: scope.name }, path: [], type: "RawGroupFile" };
    case "here": return { target: { kind: "project" }, path: ["app", scope.name], type: "RawApp" };
    default: return { target: { kind: "project" }, path: [], type: "RawConfig" };
  }
}

/** A place in a draft: what it holds, what the file holds there, and how to change it. */
function rootSlot(draft) {
  return {
    get: () => draft.value,
    was: () => draft.file.value ?? {},
    set: (value) => draft.set(value ?? {}),
  };
}
function childSlot(slot, key, keep = false) {
  const at = (value) => (isTable(value) ? value[key] : undefined);
  return {
    get: () => at(slot.get()),
    was: () => at(slot.was()),
    set(value) {
      const held = isTable(slot.get()) ? { ...slot.get() } : {};
      if (value === undefined && !keep) delete held[key];
      else held[key] = value ?? {};
      slot.set(Object.keys(held).length ? held : undefined);
    },
  };
}
/** A table that may be written as its main setting alone: `network = "deny"`. */
function openSlot(slot, shorthand) {
  if (!shorthand) return slot;
  const open = (value) => (value === undefined || isTable(value) ? value : { [shorthand]: value });
  return {
    get: () => open(slot.get()),
    was: () => open(slot.was()),
    set(value) {
      const alone = value && Object.keys(value).length === 1 && shorthand in value;
      slot.set(alone && !isTable(slot.get()) ? value[shorthand] : value);
    },
  };
}
/** The saved entry the one at `index` of `held` comes from: the same one wherever it stood, or else
 * the one of that place when no other entry is it. */
function savedOf(held, saved, index) {
  const twin = saved.find((was) => same(was, held[index]));
  return twin ?? (held.some((other) => same(other, saved[index])) ? undefined : saved[index]);
}
function itemSlot(list, index) {
  return {
    get: () => list.get()[index],
    was: () => savedOf(list.get(), list.was(), index),
    set: (value) => list.set(list.get().map((held, i) => (i === index ? value ?? {} : held))),
  };
}

// ---------------------------------------------------------------- one setting

/** The settings on screen, to mark the ones whose change is not saved. */
let marks = [];
/** What a launch resolves where nothing is set here, for the scope on screen. */
let resolved;

function drawMarks() {
  // One that is not in the page yet is on its way there.
  marks = marks.filter((mark) => { mark.seen ||= mark.dot.isConnected; return mark.dot.isConnected || !mark.seen; });
  for (const { dot, reset, turn, slot, rules, retell } of marks) {
    dot.hidden = same(slot.get(), slot.was());
    if (reset) reset.hidden = slot.get() === undefined;
    if (turn) turn.hidden = !rules();
    retell();
  }
  drawCounts();
}

const ORIGINS = { Default: "default", Global: "set for every project", Project: "set by the project", Inherited: "set for every app" };

/** The value a launch takes for `path` when it is not set here, and who set it. */
function inherited(field, slot, path) {
  const view = resolved;
  const rules = view?.network?.Allowlist;
  const events = [...new Set(view?.notify?.events.map(([, mode]) => mode))];
  /** Of these only the whole table is told who set it, and what it leaves out is told as nothing. */
  const ofTable = (value, origin) => [value ?? field.default, same(value ?? field.default, field.default) ? "Default" : origin === "Default" ? "Global" : origin];
  const known = view && {
    "network.mode": () => [networkMode(view.network), view.network_origin],
    "proc.mode": () => [view.proc.mode, view.proc_origin],
    "limits.memory_high": () => [view.limits.memory_high.value, view.limits.memory_high.origin],
    "limits.memory_max": () => [view.limits.memory_max.value, view.limits.memory_max.origin],
    "limits.tasks_max": () => [view.limits.tasks_max.value, view.limits.tasks_max.origin],
    "redact.min_len": () => [view.redact_min_len, view.redact_min_len_origin],
    "observe.record": () => [view.observe_record, view.observe_record_origin],
    "nixpkgs": () => [view.nixpkgs.source, view.nixpkgs.origin === "default" ? "Default" : "Global"],
    "gui": () => [String(view.gui).toLowerCase(), view.gui_origin],
    "home_scope": () => [view.home_scope?.split(" ")[0], view.home_scope_origin],
    "ssh_agent.confirm": () => ofTable(view.ssh_agent_confirm, view.ssh_agent_confirm_origin ?? "elsewhere"),
    "fs.git_writable": () => ofTable(view.fs_git_writable, view.fs_origin === "Inherited" ? "Inherited" : "elsewhere"),
    "fs.scan_max_kb": () => ofTable(view.fs_scan_max_kb, view.fs_origin === "Inherited" ? "Inherited" : "elsewhere"),
    "notify.mode": () => (events.length === 1 ? ofTable(events[0], view.notify_origin) : []),
    "notify.repeat_after": () => ofTable(view.notify?.repeat_after || undefined, view.notify_origin),
    "network.stats": () => [view.egress_stats, view.egress_stats_origin],
    "network.idle_timeout": () => ofTable(rules?.idle_timeout && `${rules.idle_timeout}s`, view.network_origin),
    ...Object.fromEntries(["ask_timeout", "ask_notice", "capture", "capture_max_kb", "websocket_secret", "dns_cache_ttl", "pool", "max_connections", "body_max_mb", "ca_roots"]
      .map((key) => [`network.${key}`, () => ofTable(rules?.[key], view.network_origin)])),
  }[path.join(".")];
  const [value, origin] = known?.() ??
    (view && path.length === 1 && `${path[0]}_origin` in view ? [view[path[0]], view[`${path[0]}_origin`]] : []);
  if (value === undefined || value === null || typeof value === "object") {
    return { value: field.default, from: field.default === undefined ? "" : "default" };
  }
  // The saved file sets it here, so what stands below is not known before the change is saved.
  if (slot.was() !== undefined) return slot.get() === undefined ? { value, from: "as saved", passing: true } : { from: "" };
  // Under a project stand the settings of every project alone: what its own table leaves out is
  // theirs, or the default. What an app takes from its own side is resolved as one, whichever of its
  // files says it.
  if (route.scope.kind === "project") return { value, from: ORIGINS[origin === "Default" || (origin === "Project" && same(value, field.default)) ? "Default" : "Global"] };
  const ofTheApp = origin === "Global";
  return { value, from: ofTheApp ? "set by the app or a bundle it uses" : ORIGINS[origin] ?? "set elsewhere" };
}
function networkMode(view) {
  if (typeof view === "string") return view.toLowerCase();
  return String(view?.Allowlist?.default_action ?? "deny").toLowerCase();
}

/** The settings made of several controls, which their title names as a group: it is not one more way
 * to press the first of them. */
const GROUPS = ["choice", "groups", "programs", "events", "entries", "onetable", "table", "tables"];
/** The id of the words under the title of `field`, drawn under `id`, when it has some. */
const helpOf = (field, id) => id && field.help && `${id}-help`;

function drawField(field, slot, path) {
  const id = freshId();
  const dot = h("span", { class: "dot", title: "Not saved yet", hidden: true });
  const own = childSlot(slot, field.key);
  const titled = field.kind === "table" || field.kind === "tables";
  const holder = h("div", {});
  const grouped = GROUPS.includes(field.kind);
  const name = titled ? h("h2", { class: "name", id: `${id}-name` }, field.label) : grouped ? h("span", { class: "name", id: `${id}-name` }, field.label) : h("label", { id: `${id}-name` }, field.label);
  const place = path.join(".");
  let retell;
  const rules = () => rulesOf(field, own.get());
  const reads = () => rules() && !editing.has(place);
  const draw = () => {
    // An empty list has nothing to read: it opens on the line that adds a first rule.
    if (isRuleList(field) && !rules()) editing.add(place);
    const read = reads() && ruleList(field, rules(), () => readBy(field, slot, path));
    retell = read?.tell;
    holder.replaceChildren(read ? read.list : CONTROLS[field.kind](field, own, path, id));
    if (!grouped) {
      // Rules that are read, and a list that holds tables, are no one control for the label to name.
      const one = $(`#${id}`, holder);
      name.htmlFor = one ? id : "";
      for (const [as, is] of [["role", "group"], ["aria-labelledby", `${id}-name`]]) one ? holder.removeAttribute(as) : holder.setAttribute(as, is);
    }
    if (turn) {
      turn.textContent = reads() ? "Edit" : "Done";
      turn.setAttribute("aria-label", `${turn.textContent}: ${field.label}`);
    }
  };
  const turn = isRuleList(field) && h("button", {
    class: "quiet", type: "button", hidden: true,
    onclick: () => { if (!editing.delete(place)) editing.add(place); draw(); if (!reads()) $(".add input", holder)?.focus(); },
  });
  const reset = titled ? null : h("button", {
    class: "quiet", type: "button", hidden: true, title: "Take this setting out of the file",
    onclick: () => { own.set(undefined); draw(); drawMarks(); goOn(holder); },
  }, "Unset");
  const rest = () => JSON.stringify(inherited(field, own, path));
  marks.push({ dot, reset, turn, slot: own, rules, retell: () => retell?.(), rest, stood: rest(), draw });
  draw();
  // A radio group is told as one where it is, with the same name.
  const radios = field.kind === "choice" && field.options.some((option) => option.help);
  return h("div", { class: `field${titled ? " block" : ""}`, id: `s-${place}`, ...(grouped && !radios && { role: "group", "aria-labelledby": `${id}-name`, "aria-describedby": helpOf(field, id) }) },
    h("div", { class: "field-head" },
      name, field.required && h("span", { class: "needed" }, "has to be filled"), dot, turn, reset, h("code", { class: "key" }, field.key)),
    field.help && h("p", { class: "help", id: helpOf(field, id) }, field.help),
    holder);
}

/** The settings of one table. The ones few people need stand apart, closed until one is set. */
function drawFields(type, slot, path, only) {
  const inApp = route.scope && ["app", "here"].includes(route.scope.kind);
  const shown = catalogue.types[type].fields.filter((field) =>
    (!only || only.includes(field.key)) &&
    (!field.only || field.only === route.scope.kind) &&
    (field.in !== "app" || inApp) && (field.in !== "base" || !route.scope || ["project", "global"].includes(route.scope.kind)));
  const drawn = (field) => field.key === "*"
    ? drawNamed(field, slot, path)
    : drawField(field, slot, [...path, field.key]);
  const groups = new Map();
  for (const field of shown) {
    const group = field.group ?? (field.advanced ? "More settings" : "");
    groups.set(group, [...(groups.get(group) ?? []), field]);
  }
  const plain = groups.get("") ?? [];
  groups.delete("");
  return h("div", { class: "fields" },
    plain.map((field, i) => (only && i === 0 && field.kind === "table"
      ? h("div", { id: `s-${field.key}` }, CONTROLS.table(field, childSlot(slot, field.key), [field.key]))
      : drawn(field))),
    groups.size > 0 && h("div", {}, [...groups].map(([title, fields]) => {
      const set = fields.some((field) => slot.get()?.[field.key] !== undefined);
      return h("details", { class: "more", open: set, "data-at": JSON.stringify([...path, title]) }, h("summary", {}, title), h("div", { class: "fields" }, fields.map(drawn)));
    })),
    unknownKeys(type, slot, only));
}
function unknownKeys(type, slot, only) {
  const fields = catalogue.types[type].fields;
  if (only || fields.some((field) => field.key === "*") || !isTable(slot.get())) return null;
  const strange = Object.keys(slot.get()).filter((key) => !fields.some((field) => field.key === key));
  return strange.length > 0 && h("p", { class: "hint" },
    "Also in the file, and not something this page knows: ", h("code", {}, strange.join(", ")), ". It is kept as it is.");
}

// ---------------------------------------------------------------- controls

const parseLimit = (text) => (/^\d+$/.test(text) ? Number(text) : text);
const isPlain = (value) => typeof value !== "object" || value === null;

/** Whether a mouse button or a finger is down. */
let pressed = false;
addEventListener("pointerdown", () => { pressed = true; }, true);
for (const over of ["pointerup", "pointercancel"]) addEventListener(over, () => { pressed = false; }, true);
/** Do `act` once a press under way has reached what it is on: a line put in the page before that
 * would move it from under the pointer. */
function afterPress(act) {
  if (!pressed) return act();
  const over = () => { removeEventListener("pointerup", over, true); removeEventListener("pointercancel", over, true); setTimeout(act); };
  addEventListener("pointerup", over, true);
  addEventListener("pointercancel", over, true);
}
/** Run `take` when the focus leaves `box`, and not when it leaves the window alone. */
function onLeaving(box, take) {
  box.addEventListener("focusout", (e) => { if (document.hasFocus() && !box.contains(e.relatedTarget)) take(); });
}

function lineInput(props, get, set) {
  return h("input", { type: "text", autocomplete: "off", spellcheck: "false", ...props, value: get() ?? "", oninput: (e) => set(e.target.value) });
}

const CONTROLS = {
  text(field, slot, path, id) {
    if (slot.get() !== undefined && typeof slot.get() === "object") return elsewhere();
    const rest = inherited(field, slot, path);
    return h("div", {},
      lineInput({ id, "aria-describedby": helpOf(field, id), class: "mono", placeholder: field.placeholder }, () => slot.get(), (text) => slot.set(text === "" ? undefined : text)),
      rest.value !== undefined && h("p", { class: "hint" }, `Unset: ${rest.value} (${rest.from})`));
  },
  limit(field, slot, path, id) {
    if (!isPlain(slot.get())) return elsewhere();
    const rest = inherited(field, slot, path);
    return h("div", {},
      lineInput({ id, "aria-describedby": helpOf(field, id), class: "mono", placeholder: field.placeholder }, () => slot.get(), (text) => slot.set(text === "" ? undefined : parseLimit(text.trim()))),
      rest.value !== undefined && h("p", { class: "hint" }, `Unset: ${rest.value} (${rest.from})`));
  },
  number(field, slot, path, id) {
    if (!["undefined", "number"].includes(typeof slot.get())) return elsewhere();
    const rest = inherited(field, slot, path);
    return h("div", {},
      h("input", {
        id, "aria-describedby": helpOf(field, id), type: "number", class: "mono", min: field.min, max: field.max, step: 1, placeholder: field.placeholder ?? rest.value, value: slot.get() ?? "",
        // What is no number yet reads as nothing: the one that was there is kept, and the field is marked.
        oninput: (e) => e.target.validity.badInput || slot.set(e.target.value === "" ? undefined : Math.trunc(Number(e.target.value))),
      }),
      rest.value !== undefined && h("p", { class: "hint" }, `Unset: ${rest.value} (${rest.from})`));
  },
  code(field, slot, path, id) {
    if (!isPlain(slot.get())) return elsewhere();
    return h("textarea", { id, "aria-describedby": helpOf(field, id), class: "mono", spellcheck: "false", value: slot.get() ?? "", oninput: (e) => slot.set(e.target.value === "" ? undefined : e.target.value) });
  },
  switch(field, slot, path, id) {
    if (!["undefined", "boolean"].includes(typeof slot.get())) return elsewhere();
    const rest = inherited(field, slot, path);
    const box = h("div", {});
    const draw = () => {
      const held = slot.get();
      const on = held ?? rest.value ?? false;
      box.replaceChildren(h("label", { class: `switch${held === undefined ? " unset" : ""}` },
        h("input", { id, "aria-describedby": helpOf(field, id), type: "checkbox", role: "switch", checked: on === true, onchange: (e) => { slot.set(e.target.checked); draw(); $("input", box).focus(); } }),
        h("span", {}, on ? "On" : "Off", held === undefined && rest.from && h("span", { class: "hint" }, ` (${rest.from})`))));
    };
    draw();
    return box;
  },
  choice(field, slot, path, id) {
    if (!isPlain(slot.get())) return elsewhere();
    const rest = inherited(field, slot, path);
    const wordy = field.options.some((option) => option.help);
    const box = h("div", {});
    const pick = (value) => { slot.set(value); draw(); };
    const draw = () => {
      const held = slot.get();
      const from = (option) => held === undefined && option.value === rest.value;
      const known = held === undefined || field.options.some((option) => option.value === held);
      box.replaceChildren(
        wordy
          ? h("div", { class: "options", role: "radiogroup", "aria-labelledby": `${id}-name`, "aria-describedby": helpOf(field, id) }, field.options.map((option, i) =>
              h("label", { class: `option${option.value === held ? " chosen" : ""}` },
                h("input", { type: "radio", name: id, "aria-labelledby": `${id}-${i}`, "aria-describedby": `${id}-${i}-from${option.help ? ` ${id}-${i}-help` : ""}`, checked: option.value === held, onchange: () => { pick(option.value); $("input:checked", box).focus(); } }),
                h("b", { id: `${id}-${i}` }, option.label),
                h("span", { class: "from", id: `${id}-${i}-from` }, from(option) && `In effect, ${rest.from}`),
                option.help && h("small", { id: `${id}-${i}-help` }, option.help))))
          : h("div", { class: "segments" }, field.options.map((option) =>
              h("button", {
                type: "button", "aria-pressed": String(option.value === held), "data-inherited": from(option), title: from(option) ? `In effect, ${rest.from}` : null,
                onclick: () => { pick(option.value); $(`[aria-pressed="true"]`, box).focus(); },
              }, option.label))),
        known ? "" : h("p", { class: "hint" }, "The file holds ", h("code", {}, String(held)), ", which is none of these."));
    };
    draw();
    return box;
  },
  words(field, slot, path, id) {
    return wordList(field, id, () => slot.get(), (list) => slot.set(list.length ? list : undefined));
  },
  argv(field, slot, path, id) {
    const held = () => (typeof slot.get() === "string" ? [slot.get()] : slot.get());
    return wordList({ ...field, ordered: true, long: true }, id, held, (list) =>
      slot.set(!list.length ? undefined : list.length === 1 && !Array.isArray(slot.get()) && !field.listOnly ? list[0] : list));
  },
  oneormany(field, slot, path, id) {
    const held = () => (typeof slot.get() === "string" ? [slot.get()] : slot.get());
    return wordList({ ...field, ordered: true }, id, held, (list) =>
      slot.set(!list.length ? undefined : list.length === 1 && !Array.isArray(slot.get()) ? list[0] : list));
  },
  ports(field, slot, path, id) {
    const held = () => (Array.isArray(slot.get()) && slot.get().every(isPlain) ? slot.get().map(String) : slot.get());
    return wordList(field, id, held, (list) => slot.set(list.length ? list.map(parseLimit) : undefined));
  },
  programs(field, slot, path, id) {
    const box = h("div", {});
    const draw = () => {
      const held = slot.get();
      if (held !== undefined && typeof held !== "string" && !(Array.isArray(held) && held.every((v) => typeof v === "string"))) return box.replaceChildren(elsewhere());
      box.replaceChildren(
        h("label", { class: "switch" },
          h("input", { type: "checkbox", role: "switch", checked: held !== undefined, onchange: (e) => { slot.set(e.target.checked ? [] : undefined); draw(); goOn(box); } }),
          h("span", {}, "Only the programs listed here")),
        held !== undefined && h("div", { class: "end" }, wordList(field, id, () => (typeof held === "string" ? [slot.get()].flat() : slot.get()), (list) => slot.set(list))));
    };
    draw();
    return box;
  },
  groups(field, slot, path, id) {
    if (slot.get() !== undefined && !Array.isArray(slot.get())) return elsewhere();
    const box = h("div", { class: "entries" });
    const draw = () => box.replaceChildren(
      ...(slot.get() ?? []).map((_, i) => wordList(field, null, () => slot.get()[i], (list) => {
        const groups = slot.get().map((group, at) => (at === i ? list : group)).filter((group) => group.length);
        const gone = groups.length !== slot.get().length;
        slot.set(groups.length ? groups : undefined);
        if (gone) { draw(); goOn(box.lastElementChild); }
      })),
      h("div", {}, h("button", { class: "button", id, type: "button", onclick: () => { slot.set([...(slot.get() ?? []), [""]]); draw(); goOn(box.children[slot.get().length - 1]); } }, "Add a group")));
    draw();
    return box;
  },
  pairs(field, slot, path, id) {
    if (slot.get() !== undefined && !isTable(slot.get())) return elsewhere();
    const pairs = () => Object.entries(slot.get() ?? {});
    const write = (pairs) => slot.set(pairs.length ? Object.fromEntries(pairs) : undefined);
    const key = h("input", { id, class: "mono", "aria-label": field.keyLabel, "aria-describedby": helpOf(field, id), placeholder: field.keyPlaceholder ?? field.keyLabel, spellcheck: "false", "data-adds": "" });
    const value = h("input", { class: "mono", "aria-label": field.valueLabel, placeholder: field.placeholder ?? field.valueLabel, spellcheck: "false", "data-adds": "" });
    const lines = h("ul", {});
    const line = (name, held) => {
      const first = h("input", {
        class: "mono", "aria-label": field.keyLabel, spellcheck: "false", value: name,
        onchange: (e) => {
          const renamed = e.target.value.trim();
          if (renamed && !pairs().some(([other]) => other === renamed)) {
            write(pairs().map((pair) => (pair[0] === name ? [renamed, pair[1]] : pair)));
            name = renamed;
          }
          e.target.value = name;
          call();
        },
      });
      const second = isPlain(held)
        ? lineInput({ class: "mono" }, () => held, (text) => write(pairs().map((pair) => (pair[0] === name ? [name, text] : pair))))
        : elsewhere();
      const remove = h("button", { class: "quiet", type: "button", onclick: () => { write(pairs().filter(([other]) => other !== name)); takeOut(li, key); } }, "Remove");
      const li = Object.assign(h("li", {}, first, second, remove), { named: () => name });
      const call = () => { second.setAttribute("aria-label", visible(`${field.valueLabel} of ${name}`)); remove.setAttribute("aria-label", visible(`Remove ${name}`)); };
      call();
      return li;
    };
    const add = () => {
      const [name, text] = [key.value.trim(), value.value];
      if (!name) return;
      key.value = value.value = "";
      write([...pairs().filter(([held]) => held !== name), [name, text]]);
      afterPress(() => {
        [...lines.children].find((li) => li.named() === name)?.remove();
        lines.append(line(name, text));
      });
    };
    const adding = h("div", { class: "add" }, key, value, h("button", { class: "quiet", type: "button", onclick: () => { add(); key.focus(); } }, "Add"));
    for (const input of [key, value]) input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); key.focus(); } });
    // A name alone is left there: its value may be on its way, and saving asks for it.
    onLeaving(adding, () => { if (value.value) add(); });
    lines.append(...pairs().map(([name, held]) => line(name, held)));
    return h("div", { class: "list pairs" }, lines, adding);
  },
  table(field, slot, path) {
    const type = catalogue.types[field.type];
    if (slot.get() !== undefined && !isTable(slot.get()) && !type.shorthand) return elsewhere();
    return drawFields(field.type, openSlot(slot, type.shorthand), path);
  },
  tables(field, slot, path) {
    return namedEntries(field, slot, path, []);
  },
  entries(field, slot, path) {
    if (slot.get() !== undefined && !Array.isArray(slot.get())) return elsewhere();
    return itemEntries(field, { get: () => slot.get() ?? [], was: () => listed(slot.was()), set: (list) => slot.set(list.length ? list : undefined) }, path);
  },
  onetable(field, slot, path) {
    if (slot.get() !== undefined && isPlain(slot.get())) return elsewhere();
    return itemEntries(field, { get: () => listed(slot.get()), was: () => listed(slot.was()), set: (list) => slot.set(!list.length ? undefined : list.length === 1 && !Array.isArray(slot.get()) ? list[0] : list) }, path);
  },
  events(field, slot) {
    if (slot.get() !== undefined && isPlain(slot.get())) return elsewhere();
    const modeOf = (event) => {
      const held = slot.get();
      if (Array.isArray(held)) return held.includes(event) ? undefined : "off";
      return held?.[event];
    };
    return h("div", { class: "options" }, field.options.map(({ value: event, label }) =>
      h("label", { class: "option" }, h("span", {}), h("b", {}, label),
        h("select", {
          onchange: (e) => {
            const modes = {};
            for (const { value } of field.options) if (modeOf(value)) modes[value] = modeOf(value);
            if (e.target.value) modes[event] = e.target.value;
            else delete modes[event];
            slot.set(Object.keys(modes).length ? modes : undefined);
          },
        }, h("option", { value: "" }, "As above"), field.modes.map((mode) => h("option", { value: mode.value, selected: modeOf(event) === mode.value }, mode.label))))));
  },
};

const elsewhere = () => h("p", { class: "hint" }, "This is written in a form this page does not edit. Change it in the text of the file.");
/** The entries a setting holds, which one alone may be written without a list around it. */
const listed = (value) => (Array.isArray(value) ? value : isTable(value) ? [value] : []);
/** Have the keyboard go on from the first control of `el`, when the one it was on was drawn again. */
const goOn = (el) => $("input, select, textarea, summary, .button, .segments button", el)?.focus();
/** Take `li` out of its list, and have the keyboard go on from the line next to it, or from `add`. */
function takeOut(li, add) {
  const next = li.nextElementSibling ?? li.previousElementSibling;
  li.remove();
  (next?.querySelector("button:last-child") ?? add).focus();
}

/** A list of short texts: one per line, a last line to add one, and as many as are pasted. */
function wordList(field, id, get, set) {
  const list = () => (Array.isArray(get()) ? get() : []);
  if (get() !== undefined && !(Array.isArray(get()) && get().every(isPlain))) return elsewhere();
  const names = field.suggest === "bundles" ? overview.bundles : null;
  const options = names && freshId();
  // Taking the last word out may open what the list held to a few, which it then says.
  const none = h("p", { class: "hint", role: "status", hidden: true }, field.none);
  // A line stands where its word does in the list, so each finds its word by where it is.
  const lines = h("ul", {});
  const at = (li) => [...lines.children].indexOf(li);
  const line = (held) => {
    const change = (e) => set(list().map((word, i) => (i === at(li) ? e.target.value : word)));
    const drop = () => { set(list().filter((_, i) => i !== at(li))); takeOut(li, add); };
    const up = () => {
      const [i, next] = [at(li), list().slice()];
      if (!i) return;
      [next[i - 1], next[i]] = [next[i], next[i - 1]];
      set(next);
      li.previousElementSibling.before(li);
      number();
      // The first line has nowhere to go up to, and shows no button for it.
      li.querySelector(at(li) ? ".up" : "button:last-child").focus();
    };
    const word = typeof held === "string" && held.includes("\n")
      ? h("textarea", { class: "mono", spellcheck: "false", value: held, oninput: change })
      : h("input", { class: "mono", spellcheck: "false", value: held, oninput: change });
    // A word taken out letter by letter takes its line with it.
    word.addEventListener("focusout", () => {
      if (document.hasFocus()) afterPress(() => { if (li.isConnected && !word.value) { set(list().filter((_, i) => i !== at(li))); li.remove(); number(); } });
    });
    const li = h("li", {}, word,
      field.ordered && h("button", { class: "quiet up", type: "button", onclick: up }, "Up"),
      h("button", { class: "quiet", type: "button", onclick: () => { drop(); number(); } }, "Remove"));
    return li;
  };
  /** Name what each line holds and does, by its place. */
  const number = () => {
    [...lines.children].forEach((li, i) => {
      const [word, ...buttons] = li.children;
      word.setAttribute("aria-label", `${field.label}, ${i + 1}`);
      for (const button of buttons) button.setAttribute("aria-label", visible(button.matches(".up") ? `Move ${word.value} up` : `Remove ${word.value}`));
    });
    add.placeholder = lines.children.length ? "Add another" : field.placeholder ? `Add, for example ${field.placeholder}` : "Add";
    none.hidden = lines.children.length > 0;
  };
  const put = (words) => {
    set([...list(), ...words]);
    afterPress(() => {
      lines.append(...words.map(line));
      number();
      lines.lastElementChild.scrollIntoView({ block: "nearest" });
    });
  };
  const add = h("input", { id, class: "mono", "aria-label": `Add to ${field.label}`, "aria-describedby": helpOf(field, id), spellcheck: "false", list: options, "data-adds": "" });
  const take = () => {
    const word = field.long ? add.value : add.value.trim();
    // Emptied first: a field taken out of the page tells once more that it changed.
    add.value = "";
    if (word) put([word]);
  };
  add.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); take(); } });
  onLeaving(add, take);
  add.addEventListener("paste", (e) => {
    const words = e.clipboardData.getData("text").split(/\r?\n/).map((word) => word.trim()).filter(Boolean);
    if (words.length > 1 && !add.value) { e.preventDefault(); put(words); }
  });
  lines.append(...list().map(line));
  number();
  return h("div", { class: "list" }, lines, h("div", { class: "add" }, add), field.none && none, names && h("datalist", { id: options }, names.map((name) => h("option", { value: name }))));
}

// ---------------------------------------------------------------- rules, to read

/** The lists of rules that are open to be changed. The others are there to be read. */
const editing = new Set();
/** What sbx said each rule does, by its list, what the list is read by, and its text. */
let toldRules = new Map();

const isRuleList = (field) => field.rule !== undefined;
/** The entries of a list that are there to read, or none: a shape that is no list of words is left to the control. */
function rulesOf(field, held) {
  const list = field.kind === "programs" && typeof held === "string" ? [held] : held;
  return isRuleList(field) && Array.isArray(list) && list.length && list.every((rule) => typeof rule === "string") ? list : null;
}

/** What decides how the rules of a list are read, besides their text. */
function readBy(field, table, path) {
  const { kind, name } = route.scope;
  if (field.rule === "network") {
    return ["app", "here"].includes(kind) ? { app: name } : { shared: kind === "bundle" || path[0] === "apps" };
  }
  if (field.rule === "tasks" && path.at(-3) === "exec") return { caller: path.at(-2) };
  if (field.rule === "programs") {
    const slot = childSlot(table, "mode");
    if (slot.get() !== undefined) return { mode: String(slot.get()) };
    const choice = catalogue.types.ProcTable.fields.find((held) => held.key === "mode");
    const rest = inherited(choice, slot, [...path.slice(0, -1), "mode"]);
    return rest.passing ? {} : { mode: rest.value };
  }
  return {};
}

/** What each of `rules` does, asked of sbx in one call for those it has not said yet. */
async function tellRules(field, by, rules) {
  // An answer that comes once the page is drawn anew speaks of the files as they were before.
  const known = toldRules;
  const key = (rule) => JSON.stringify([field.rule, field.key, by, rule]);
  const missing = [...new Set(rules)].filter((rule) => !known.has(key(rule)));
  if (missing.length) {
    const { rules: said } = await call("rules", { project, about: field.rule, list: field.key, ...by, rules: missing });
    missing.forEach((rule, i) => known.set(key(rule), said[i]));
  }
  return rules.map((rule) => known.get(key(rule)));
}

/**
 * A list of rules, one line each, that opens on what the rule does. `tell` says it anew, on the
 * lines as they stand, once what the rules are read by has changed.
 */
function ruleList(field, rules, by) {
  const rows = rules.map((rule) => {
    const gist = h("span", { class: "gist" });
    const inside = h("div", { class: "inside" }, h("p", { class: "hint" }, "Reading the rule…"));
    return { gist, inside, line: h("li", {}, h("details", {}, h("summary", {}, h("code", {}, rule), gist), inside)) };
  });
  let asked;
  const tell = () => {
    const under = by();
    const turn = JSON.stringify(under);
    if (turn === asked) return;
    asked = turn;
    const draw = (each) => { if (turn === asked) rows.forEach(each); };
    tellRules(field, under, rules).then(
      (said) => draw((row, i) => { drawGist(row.gist, said[i]); row.inside.replaceChildren(...drawFacts(said[i])); }),
      (e) => draw((row) => row.inside.replaceChildren(h("p", { class: "hint" }, `What this rule does could not be read: ${e.message}`))));
  };
  tell();
  return { list: h("ul", { class: "rules", "aria-label": field.label }, rows.map((row) => row.line)), tell };
}

function drawGist(gist, told) {
  gist.classList.toggle("wide", told.wide === true);
  gist.classList.toggle("bad", told.fault !== undefined);
  gist.textContent = told.gist;
}

/** What one rule does, or the rules of the group it stands for. */
function drawFacts(told) {
  if (told.fault !== undefined) return [h("p", { class: "bad" }, told.fault)];
  if (!told.group) return [h("dl", {}, told.facts.map(([name, say]) => [h("dt", {}, name), h("dd", {}, say)]))];
  return [
    h("p", {}, "Stands for the destinations of the network group ", h("a", { href: linkTo({ kind: "group", name: told.group }, null) }, told.group), "."),
    h("ul", { class: "rules" }, told.rules.map((rule) => {
      const gist = h("span", { class: "gist" });
      drawGist(gist, rule);
      return h("li", {}, h("details", {}, h("summary", {}, h("code", {}, rule.rule), gist), h("div", { class: "inside" }, drawFacts(rule))));
    })),
  ];
}

/** What an entry holds, in a few words, for its closed line. */
function about(value) {
  const held = Array.isArray(value) && value.every(isTable) ? value[0] : value;
  if (typeof held === "string") return held;
  if (Array.isArray(held)) return held.join(" ").split("\n")[0];
  if (!isTable(held)) return "";
  const main = held.description ?? held.cmd ?? held.from ?? held.path ?? held.key ?? held.by ?? held.match ?? held.use ?? held.socket;
  return main === undefined ? Object.keys(held).join(", ") : [main].flat().join(" ").split("\n")[0];
}

/** The entries of a table whose names the writer chooses. */
function namedEntries(field, slot, path, reserved) {
  if (slot.get() !== undefined && !isTable(slot.get())) return elsewhere();
  const box = h("div", { class: "entries" });
  const { shorthand } = catalogue.types[field.type];
  const names = () => Object.keys(slot.get() ?? {}).filter((name) => !reserved.includes(name));
  const draw = (opened) => {
    const input = h("input", { class: "mono", "aria-label": field.keyLabel, placeholder: field.keyPlaceholder ?? field.keyLabel, spellcheck: "false", "data-adds": "" });
    const add = (e) => {
      e.preventDefault();
      const name = input.value.trim();
      if (!name || reserved.includes(name)) return input.focus();
      if (!names().includes(name)) slot.set({ ...(slot.get() ?? {}), [name]: {} });
      draw(name);
      goOn($("details[open] > .inside", box));
    };
    box.replaceChildren(
      ...names().map((name) => {
        const own = childSlot(slot, name, true);
        const line = h("span", { class: "about" }, about(own.get()));
        const inside = h("div", { class: "inside" });
        const entry = h("details", { class: "entry", open: name === opened, "data-at": JSON.stringify([...path, name]), ontoggle: () => {
          if (entry.open && !inside.firstChild) fill();
          if (!entry.open) line.textContent = visible(about(own.get()));
        } }, h("summary", {}, h("code", {}, name), line), inside);
        const fill = () => {
          const held = own.get();
          inside.replaceChildren(
            field.many && !isPlain(held) ? credentials(field, own, [...path, name])
              : isTable(held) || shorthand ? drawFields(field.type, openSlot(own, shorthand), [...path, name])
                : elsewhere(),
            h("div", { class: "row end" },
              h("button", { class: "button danger", type: "button", onclick: () => {
                const { [name]: _, ...rest } = slot.get();
                const at = names().indexOf(name);
                slot.set(Object.keys(rest).length ? rest : undefined);
                draw();
                goOn(box.children[at]);
              } }, `Remove ${name}`)));
          drawMarks();
        };
        if (name === opened) fill();
        return entry;
      }),
      h("form", { class: "row", onsubmit: add }, input, h("button", { class: "button" }, field.add ?? "Add")));
    if (box.isConnected) drawMarks();
  };
  draw();
  return box;
}

/** The named entries that stand in a table beside its own settings, as hosts do in `[secret]`. */
function drawNamed(field, slot, path) {
  return h("div", { class: "field" },
    h("div", { class: "field-head" }, h("span", { class: "name" }, field.label)),
    field.help && h("p", { class: "help" }, field.help),
    namedEntries(field, slot, path, field.reserved ?? []));
}

/** The credentials of one host: one, or several. */
function credentials(field, slot, path) {
  const box = h("div", {});
  const list = () => (Array.isArray(slot.get()) ? slot.get() : [slot.get() ?? {}]);
  const items = {
    get: list,
    was: () => listed(slot.was()),
    set: (held) => slot.set(held.length === 1 && !Array.isArray(slot.get()) ? held[0] : held),
  };
  const draw = () => {
    box.replaceChildren(
      ...list().map((_, i) => h("div", { class: "credential" },
        drawFields(field.type, itemSlot(items, i), [...path, i]),
        list().length > 1 && h("div", { class: "row end" }, h("button", { class: "button", type: "button", onclick: () => { items.set(list().filter((_, at) => at !== i)); draw(); goOn(box.children[i]); } }, "Remove this credential")))),
      h("div", { class: "row end" }, h("button", { class: "button", type: "button", onclick: () => { slot.set([...list(), {}]); draw(); goOn(box.children[list().length - 1]); } }, "Add another for this host")));
    if (box.isConnected) drawMarks();
  };
  draw();
  return box;
}

/** A list of small tables. */
function itemEntries(field, items, path) {
  const { get, set } = items;
  const box = h("div", { class: "entries" });
  const { shorthand } = catalogue.types[field.type];
  const draw = () => {
    box.replaceChildren(
      ...get().map((_, i) => h("div", { class: "entry" }, h("div", { class: "inside" },
        drawFields(field.type, openSlot(itemSlot(items, i), shorthand), [...path, i]),
        h("div", { class: "row end" }, h("button", { class: "button danger", type: "button", onclick: () => { set(get().filter((_, at) => at !== i)); draw(); goOn(box.children[i]); } }, "Remove"))))),
      h("div", {}, h("button", { class: "button", type: "button", onclick: () => { set([...get(), shorthand ? "" : {}]); draw(); goOn(box.children[get().length - 1]); } }, field.add ?? "Add")));
    if (box.isConnected) drawMarks();
  };
  draw();
  return box;
}

// ---------------------------------------------------------------- the file beside the form

/** The view of the file the person chose, or none: its changes once there are any. */
let fileTab;

function tomlLine(text) {
  const line = h("div", {});
  if (/^\s*#/.test(text)) line.append(h("span", { class: "comment" }, text));
  else if (/^\s*\[/.test(text) && /\]\s*(#.*)?$/.test(text)) line.append(h("span", { class: "table" }, text));
  else {
    let at = 0;
    for (const found of text.matchAll(/"(?:\\.|[^"\\])*"|'[^']*'|#.*$/g)) {
      line.append(visible(text.slice(at, found.index)), h("span", { class: found[0][0] === "#" ? "comment" : "string" }, found[0]));
      at = found.index + found[0].length;
    }
    line.append(visible(text.slice(at)));
  }
  return line;
}

/** Each run of changed lines, what it takes out before what it puts in. */
function drawDiff(lines) {
  const runs = [];
  for (const line of lines) {
    if (line.at) runs.push({ at: line.at, removed: [], added: [] });
    runs.at(-1)[line.added ? "added" : "removed"].push(line);
  }
  const drawn = (lines, name) => lines.map((line) => [
    h("div", { class: name }, line.text),
    line.unended && h("div", { class: "unended" }, line.unended),
  ]);
  return runs.flatMap(({ at, removed, added }) => [
    h("div", { class: "at" }, `line ${removed.length ? at[0] : at[1]}`),
    drawn(removed, "removed"),
    drawn(added, "added"),
  ]);
}

const fewOf = ({ names, more }) => `${names.join(", ")}${more ? ` and ${more} more` : ""}`;

const RISKS = { high: "High", notable: "Notable", info: "Plain" };
// A project may give one thing to every app it declares: its line names the first few, and holds
// the names of all.
const APPS_NAMED = 5;
function drawGrants(grants) {
  const of = (apps) => apps.length > 0 && ` for ${fewOf({ names: apps.slice(0, APPS_NAMED), more: Math.max(0, apps.length - APPS_NAMED) })}`;
  return h("ul", { class: "grants" }, grants.map(({ risk, field, what, apps, why }) => h("li", { class: risk },
    h("span", { class: "risk" }, RISKS[risk]),
    h("span", { class: "what" }, h("code", {}, field), " ", what, of(apps)),
    why && h("small", {}, why),
    apps.length > APPS_NAMED && everyApp(apps))));
}
// The names are written as the block is unfolded: a review may hold as many of these as rules.
function everyApp(apps) {
  const names = h("div", {});
  return h("details", { class: "more", ontoggle: () => names.replaceChildren(h("span", {}, apps.join(", "))) },
    h("summary", {}, `All ${apps.length} apps`), names);
}
const told = (title, lines, bad) => lines?.length > 0 && h("div", { class: bad ? "bad" : "" }, h("h3", {}, title), h("ul", {}, lines.map((line) => h("li", {}, line))));

function currentDraft() {
  return route.scope && drafts.get(keyOf(placeOf(route.scope).target));
}

function drawCounts() {
  const draft = currentDraft();
  const button = $(".sheet-button");
  if (button) button.textContent = draft?.touched ? "Review and save" : "Show the file";
}

/** Slide the file over the page or away, where there is no room for the two. */
function showFile(open) {
  const pane = $(".ink-pane");
  if (!pane || pane.classList.contains("open") === open) return;
  pane.classList.toggle("open", open);
  $(".sheet-button").setAttribute("aria-expanded", String(open));
  $(open ? ".close-sheet" : ".sheet-button").focus();
}

/** Draw the file beside the form, and leave the keyboard on the button it was on there. */
function drawFile() {
  const pane = $(".ink-pane");
  if (!pane) return;
  const on = pane.contains(document.activeElement) && document.activeElement.textContent;
  drawPane(pane);
  if (on && document.activeElement === document.body) [...pane.querySelectorAll("button")].find((button) => button.textContent === on)?.focus();
}

function drawPane(pane) {
  const draft = currentDraft();
  $(".shell").classList.toggle("no-file", !draft);
  pane.hidden = !draft;
  $(".sheet-button").hidden = !draft;
  drawCounts();
  if (!draft) return;
  const { file, outcome } = draft;
  const writing = draft.asText !== undefined;
  const view = fileTab ?? (draft.touched ? "changes" : "whole");
  const tab = (id, label) => h("button", { type: "button", "aria-pressed": String(!writing && view === id), onclick: async () => { if (!writing || (await leaveText(draft))) { fileTab = id; drawFile(); } } }, label);
  const held = $("textarea", pane);
  if (writing && held?.dataset.of === keyOf(draft.target)) {
    // It is another text once the file was read again: the field's own would be saved over it.
    held.value = draft.asText;
    $(".verdict", pane).replaceWith(drawVerdict(draft));
    $("footer", pane).replaceWith(drawActions(draft));
    return;
  }
  const text = outcome?.text ?? file.text;
  pane.replaceChildren(
    h("header", {},
      h("button", { class: "button close-sheet", type: "button", onclick: () => showFile(false) }, "Close"),
      h("h2", {}, file.path.split("/").pop()),
      h("p", { class: "where" }, file.path, file.link && `, a link to ${file.link}`),
      h("div", { class: "tabs" },
        tab("changes", "Changes"), tab("whole", "Whole file"),
        h("button", { type: "button", "aria-pressed": String(writing), onclick: () => writing || editText(draft) }, "Edit as text"))),
    writing
      ? h("textarea", { "data-of": keyOf(draft.target), "aria-label": "Text of the file", spellcheck: "false", value: draft.asText, oninput: (e) => { draft.asText = e.target.value; draft.changed(); } })
      : view === "whole"
        ? (text ? h("pre", { class: "toml" }, text.replace(/\n$/, "").split("\n").map(tomlLine)) : h("p", { class: "toml empty" }, "The file does not exist yet."))
        : outcome?.diff.length
          ? h("pre", { class: "toml" }, drawDiff(outcome.diff))
          : h("p", { class: "toml empty" }, draft.problem ? "" : draft.touched ? "Working out the change…" : "Nothing changed yet. What you change on the left shows here as it will be written."),
    drawVerdict(draft),
    drawActions(draft));
}

function drawVerdict(draft) {
  const { outcome, problem, file, saved } = draft;
  if (saved) {
    return h("div", { class: "verdict" }, told("Saved, and not read again", [saved.why]),
      h("div", {}, h("button", { class: "button", type: "button", onclick: () => readBack(draft) }, "Read it again")));
  }
  if (problem) {
    // What the server did not refuse, it may take at the next try: a save that failed has its button.
    const again = problem.status === 409 ? ["Load the file again", () => reload(draft)] : !outcome && !(problem.status < 500) && ["Try again", () => draft.preview()];
    return h("div", { class: "verdict" }, told(problem.lost ? "The console did not answer" : "This cannot be written", [problem.message], true),
      again && h("div", {}, h("button", { class: "button", type: "button", onclick: again[1] }, again[0])));
  }
  return h("div", { class: "verdict" },
    !outcome && file.unreadable && told("The file does not read as TOML", [file.unreadable], true),
    outcome && [
      told("This cannot be saved", outcome.refused, true),
      told("A launch would stop", outcome.stops, true),
      told("Wrong before this change too", outcome.faults),
      told("Note", outcome.notes),
      !outcome.refused.length && outcome.grants?.length > 0 && (outcome.may_trust
        ? h("div", {}, h("h3", {}, "What this change grants"), drawGrants(outcome.grants))
        : h("details", { class: "more" }, h("summary", {}, `What the file grants once approved: ${count(outcome.grants.length, "item")}`), drawGrants(outcome.grants))),
      changesReach(draft) && h("div", {}, h("button", { class: "button", type: "button", onclick: () => showTrial(draft) }, "Try it on past requests")),
    ]);
}

/** Whether what `draft` changes may have a request answered another way: the rules of a project or
 * of its apps, or the bundles that bring them some. */
function changesReach({ target, outcome, touched, file }) {
  if (target.kind !== "project" || !touched || !outcome?.value || outcome.refused.length) return false;
  const rules = ({ network = null, use = null } = {}) => ({ network, use });
  const reach = (value) => ({ own: rules(value ?? {}), apps: Object.fromEntries(Object.entries(value?.app ?? {}).map(([name, app]) => [name, rules(app)])) });
  return !same(reach(file.value), reach(outcome.value));
}

/** What the rules make of a request, as saved, then with a change. */
const FATES = { refused: "refused", asked: "asked about", read: "read as HTTPS", allowed: "let through" };
const FATED = { refused: "Refused with this change", asked: "Asks you with this change", read: "Raw connections no longer let through as they are", allowed: "Let through with this change" };

/** What `draft` would have made of the requests the sessions of the project already sent. */
async function showTrial(draft) {
  const id = freshId();
  const { fill, close, open } = laterDialog(id, [h("h2", { id }, "This change, on past requests")]);
  const end = () => h("div", { class: "row" }, close());
  fill(h("p", { class: "help" }, "Reading what the sessions of this project asked for…"), end());
  open();
  let said;
  try {
    await draft.settle();
    said = await call("trial", { project, target: draft.target, base: draft.file.base, text: draft.outcome?.text ?? draft.file.text });
  } catch (e) {
    fill(unread(e.message), end());
    return;
  }
  const { sessions, requests, changed, changes, more, unknown, gone, silent, cut } = said;
  const all = `${count(requests, "request")} of ${count(sessions, "session")}`;
  const line = ({ app, to, method, was, by, times }) => h("li", {},
    h("code", {}, `${method === "WS" ? "WebSocket" : method} ${to}`.trim()),
    h("span", {}, [`${count(times, "time")}, ${FATES[was]} as saved`, app && `in ${app}`].filter(Boolean).join(", "), by && [", by ", h("code", {}, by)]));
  fill(
    h("p", {}, !requests ? "There is nothing to try it on yet."
      : changed ? `${changed} of the ${all} ${changed === 1 ? "is" : "are"} answered another way.`
      : `Nothing changes for the ${all}.`),
    !requests && h("p", { class: "help" }, "A session that runs has its latest requests. One that ended left them when ", h("a", { href: RECORDS }, "the setting for it"), " is on."),
    Object.entries(FATED).map(([will, title]) => {
      const these = changes.filter((change) => change.will === will);
      return these.length > 0 && h("section", {}, h("h3", {}, title), h("ul", { class: "tried" }, these.map(line)));
    }),
    more > 0 && h("p", { class: "help" }, `${more} more not listed.`),
    [
      cut && "Some sessions no longer have their first requests, or the last ones.",
      unknown > 0 && `${count(unknown, "request")} left out: the session does not say whether the sandbox asked, or a task.`,
      gone.length > 0 && `The sessions of ${gone.join(", ")} are left out: the settings have no such app.`,
      silent.length > 0 && `Not read: ${silent.join("; ")}.`,
      requests > 0 && "The rules as saved are compared with this change, whatever each session answered at the time. What a task asked for is left out, since a task has rules of its own.",
    ].filter(Boolean).map((note) => h("p", { class: "help" }, note)),
    end(),
  );
}

function drawActions(draft) {
  const { outcome, problem, file } = draft;
  // While a change is looked at, saving waits for what is told of it.
  const ready = !draft.saved && draft.touched && (!problem || (outcome && problem.status !== 409)) && !outcome?.refused.length;
  const save = (label, trust, primary) => h("button", { class: `button${primary ? " primary" : ""}`, type: "button", disabled: !ready, onclick: (e) => write(draft, trust, e.target) }, label);
  const others = [...drafts.values()].filter((other) => other !== draft && other.touched);
  return h("footer", {},
    file.gated && outcome?.may_trust ? [save("Save and trust", true, true), save("Save only", false)] : save("Save", false, true),
    draft.touched && !draft.saved && h("button", { class: "button", type: "button", onclick: () => { draft.drop(); $("textarea", $(".ink-pane"))?.remove(); draft.preview(); drawPage(); } }, "Discard"),
    file.gated && draft.touched && outcome && !outcome.may_trust && h("p", { class: "others" }, `Saved without trust: ${outcome.why_untrusted}. You can review and trust it after.`),
    others.length > 0 && h("p", { class: "others" }, "Also changed and not saved: ", others.flatMap((other, i) => [i > 0 && ", ", h("a", { href: linkTo(scopeOf(other.target), null) }, other.target.name ?? other.file.path.split("/").pop())])));
}
const scopeOf = (target) => (target.kind === "project" ? { kind: "project" } : target);

/** Said where the forms and the text would take over from one another, on a file that was saved and
 * could not be read since. */
const UNREAD = "Read the file again first: it was saved, and this page does not have it yet.";

/** Have the file be edited as text, with what the forms changed in it. */
async function editText(draft) {
  await draft.settle();
  if (draft.saved) return toast(UNREAD);
  if (draft.touched && !draft.outcome) return toast("What you changed cannot be written yet. Correct it, or discard it.");
  draft.asText = draft.outcome?.text ?? draft.file.text;
  drawFile();
  await drawPage();
  $(".ink-pane textarea")?.focus();
}

/** Go back to the forms: they are laid on the text as it was edited. */
async function leaveText(draft) {
  await draft.settle();
  if (draft.saved) {
    toast(UNREAD);
    return false;
  }
  if (draft.asText === draft.file.text && draft.file.value !== null) {
    draft.drop();
  } else {
    if (!draft.outcome?.value || draft.outcome.text !== draft.asText) {
      toast("The forms come back once the text reads as TOML.");
      return false;
    }
    draft.value = draft.outcome.value;
    draft.laidOn = draft.asText;
    draft.asText = undefined;
  }
  $("textarea", $(".ink-pane"))?.remove();
  draft.preview();
  drawPage();
  return true;
}

/** Read again a file that was saved, and draw what it holds: what was changed since stays. */
async function readBack(draft) {
  try {
    await draft.look();
    await readOverview();
  } catch (e) {
    if (draft.saved) draft.saved.why = e.message;
    return drawFile();
  }
  $("textarea", $(".ink-pane"))?.remove();
  drawFile();
  drawPage();
}

async function reload(draft) {
  await draft.load();
  $("textarea", $(".ink-pane"))?.remove();
  drawFile();
  drawPage();
}

/** Where a line that adds something stands, which another drawing of its page has as well. */
const placeOfAdding = (input) => JSON.stringify([input.closest('[id^="s-"]')?.id, input.getAttribute("aria-label")]);
/** What is unfolded in `page`, which is about to be drawn anew, and what is typed and not added in
 * its lines that add something. They are emptied: a line that goes adds what is left in it. */
function leaveOff(page) {
  const unfolded = [...page.querySelectorAll("details[data-at][open]")].map((el) => el.dataset.at);
  const typed = [...page.querySelectorAll("[data-adds]")].filter((input) => input.value || input === document.activeElement).map((input) => {
    const { value: text, selectionStart, selectionEnd } = input;
    input.value = "";
    return { at: placeOfAdding(input), text, on: input === document.activeElement && [selectionStart, selectionEnd] };
  });
  return { unfolded, typed };
}
/** Have `page`, now that it is drawn anew, go on from where it was left off, and tell what was
 * typed in a line it has no more. */
function goOnFrom(page, { unfolded, typed }) {
  // The outermost first, which draws the ones inside it.
  for (const at of unfolded) {
    const el = [...page.querySelectorAll("details[data-at]")].find((el) => el.dataset.at === at);
    if (!el || el.open) continue;
    el.open = true;
    // A browser tells of it later, and what is in there is needed now.
    el.dispatchEvent(new Event("toggle"));
  }
  const lines = new Map([...page.querySelectorAll("[data-adds]")].map((input) => [placeOfAdding(input), input]));
  const gone = typed.filter(({ at, text, on }) => {
    const input = lines.get(at);
    if (!input) return text.trim();
    input.value = text;
    // A list is filtered by what is typed.
    input.dispatchEvent(new Event("input"));
    if (on) {
      input.focus({ preventScroll: true });
      input.setSelectionRange(...on);
    }
    return false;
  });
  if (gone.length) toast(`This page changed elsewhere, and has no line any more for what you typed and did not add: ${gone.map(({ text }) => `“${text.trim()}”`).join(", ")}.`, true);
}

/** What is typed in a line of the page that adds something, and was not added. */
const unadded = () => [...document.querySelectorAll(".page [data-adds]")].find((input) => input.value.trim());

/** What a person was shown of a change before it is trusted with it. */
const shownOf = (outcome) => outcome && [outcome.refused, outcome.stops, outcome.grants];

async function write(draft, trust, button) {
  const typed = unadded();
  if (typed) {
    showFile(false);
    typed.focus();
    return inform("Nothing is saved yet", [`“${typed.value.trim()}” is typed and not added. Add it, or clear it, then save.`]);
  }
  button.disabled = true;
  const shown = shownOf(draft.outcome);
  await draft.settle();
  const { outcome } = draft;
  if (!draft.touched || !outcome || outcome.refused.length) return drawFile();
  if (trust && !same(shown, shownOf(outcome))) {
    drawFile();
    return toast("Your last change is in what this grants now. Read it, then save.", true);
  }
  // Nothing is typed in a form that is about to be read again.
  const shell = $(".shell");
  shell.inert = true;
  try {
    const done = await call("apply", { project, target: draft.target, base: draft.file.base, text: outcome.text, trust });
    await tellSaved(draft, outcome, done);
  } catch (e) {
    draft.problem = e;
    drawFile();
  } finally {
    shell.inert = false;
  }
  // The button is drawn anew: the keyboard goes on from the page.
  if (document.activeElement === document.body) $(".page")?.focus({ preventScroll: true });
}

/** Have the page `read` again what it shows, once something was done: why it could not, if so. What
 * was done is done whatever comes of this, which does not fail. */
async function readAgain(read) {
  try {
    await read();
  } catch (e) {
    // The page that says the session ended has nothing to be read again.
    return token ? e.message : undefined;
  }
}
const notRead = (why) => why && `This page could not be read again: ${why}`;

/** Tell what is `done`, with what there is to know of it. */
function tellDone(done, lines) {
  const said = lines.filter(Boolean);
  if (said.length) inform(done, said);
  else toast(done);
}

/** Draw `draft` as it was saved with this `outcome`, and tell what was `done`. */
async function tellSaved(draft, outcome, done) {
  const { asText, value } = draft;
  draft.saved = { text: outcome.text, asText, value };
  const why = await readAgain(async () => {
    await draft.load();
    // The history leads to another page while this one waits.
    if (currentDraft() === draft) $("textarea", $(".ink-pane"))?.remove();
    const moved = await readOverview();
    if (currentDraft() !== draft) {
      if (moved && STANDING.includes(route.page)) await drawPage(true);
    } else if (asText !== undefined) await drawRoute();
    else await drawSaved();
  });
  if (why) {
    if (draft.saved) draft.saved.why = why;
    drawFile();
  }
  const said = [...done.stops.map((stop) => `A launch now stops: ${stop}`), ...done.notes.filter((note) => !outcome.notes.includes(note)), notRead(why)].filter(Boolean);
  const keeps = keepsFormer(draft.target);
  const saved = done.trusted ? "Saved and trusted" : "Saved";
  if (said.length) inform(saved, [...said, keeps].filter(Boolean));
  else if (done.trusted || !draft.file.gated) toast(keeps ? `${saved}. ${keeps}` : saved, Boolean(keeps));
  else toast([saved, overview.trust === "changed" ? "A launch stops until you approve it" : "Review it to trust it", keeps].filter(Boolean).join(". ").replace(/\.?$/, "."), true);
}

/** What the sessions that run now make of a change in the file of `target`: a session reads its
 * settings once, when it starts. Nothing where none of them read that file. */
function keepsFormer({ kind, name }) {
  const reads = { app: (session) => session.app === name, project: (session) => session.project === project }[kind];
  const running = (live?.sessions ?? []).filter(reads ?? (() => true));
  if (!running.length) return undefined;
  return running.length === 1 ? `${running[0].name} runs now, and keeps the settings it started with.` : `The ${running.length} sessions that run now keep the settings they started with.`;
}

/** Draw what a save changes of the page on screen, and leave the rest where it is. */
async function drawSaved() {
  await resolve();
  for (const mark of marks) {
    const stands = mark.rest();
    if (stands !== mark.stood) mark.draw();
    mark.stood = stands;
  }
  $(".page .waiting-trust")?.replaceWith(drawWaits(currentDraft()));
  // An app that was only a name has a file from its first save.
  for (const button of document.querySelectorAll(".page .deletes, .page .exports")) button.hidden = !isSaved(route.scope);
  drawMarks();
  drawFile();
}

// ---------------------------------------------------------------- pages

const enc = encodeURIComponent;
const linkTo = (scope, section) => `#/edit/${scope.kind}/${enc(scope.name ?? "-")}/${section ?? ""}`;

function readRoute() {
  const [, page, kind, name, section, field] = location.hash.split("/").map(decodeURIComponent);
  if (page === "activity") return { page, pid: Number(kind), start: name, view: section };
  if (page === "start" || page === "upgrade") return { page, app: kind };
  if (page === "terminal") return { page, id: kind };
  if (page === "connections") return { page, view: kind };
  if (page === "checks") return { page, about: kind, app: name === "-" ? undefined : name, what: section };
  if (page !== "edit") return { page: page || "home" };
  const scope = name === "-" ? { kind } : { kind, name };
  return { page, scope, section: section || sectionsOf(scope)[0].id, field };
}
function sectionsOf(scope) {
  const fields = catalogue.types[placeOf(scope).type].fields;
  return catalogue.sections.filter((section) => fields.some((field) =>
    section.fields.includes(field.key) && (!field.only || field.only === scope.kind)));
}

/** How many looks at the overview were begun, and which of them is the one that is held. */
let looks = 0;
let looked = 0;
/** Read again what the bar, the map and the lists of names stand on: whether any of it moved. */
async function readOverview() {
  const look = ++looks;
  const now = await call("overview", { project });
  // What a later one told is how things are, of this project or of the one the page has turned to.
  if (look < looked) return false;
  looked = look;
  if (same(now, overview)) return false;
  overview = now;
  drawTrustChip();
  drawMap();
  return true;
}

function drawTrustChip() {
  const words = { untrusted: "Settings not approved", changed: "Changed since you approved it", trusted: "Trusted" }[overview.trust];
  $(".chip")?.replaceChildren(...(words ? [h("button", { class: `trust${overview.trust === "trusted" ? "" : " waits"}`, type: "button", onclick: () => (location.hash = "#/trust") }, h("span", {}, words), h("b", { "aria-hidden": "true" }, "Review"))] : []));
}

/** Slide the map over the page or away, in a narrow window. */
function showMap(open) {
  const map = $(".map");
  if (map.classList.contains("open") === open) return;
  map.classList.toggle("open", open);
  $(".menu-button").setAttribute("aria-expanded", String(open));
}

function drawFrame() {
  const pane = h("aside", { class: "ink-pane", id: "file", "aria-label": "The file" });
  document.body.replaceChildren(h("div", { class: "shell no-file" },
    h("header", { class: "bar" },
      h("button", { class: "button menu-button", type: "button", "aria-expanded": "false", "aria-controls": "map", onclick: () => showMap(!$(".map").classList.contains("open")) }, "Menu"),
      h("a", { class: "brand", href: "#/" }, h("img", { src: "/mark.svg", alt: "" }), h("span", {}, "sbx")),
      h("button", { class: "button project", type: "button", title: `Project: ${project}`, onclick: chooseProject }, h("span", {}, h("bdi", { dir: "ltr" }, project))),
      h("a", { class: "trust waits asks", href: "#/requests", hidden: true }),
      h("span", { class: "chip" }),
      h("div", { class: "spacer" }),
      h("button", { class: "button finder", type: "button", onclick: find, "aria-label": "Find a page or a setting" }, h("b", { "aria-hidden": "true" }, "Find"), h("span", {}, "Find a page or a setting"), h("kbd", {}, "Ctrl K")),
      themeButton()),
    h("div", { class: "strip", role: "status", hidden: true }),
    h("nav", { class: "map", id: "map", "aria-label": "Settings" }),
    h("main", { class: "page", tabindex: "-1" }),
    pane),
    h("button", { class: "button primary sheet-button", type: "button", hidden: true, "aria-expanded": "false", "aria-controls": "file", onclick: () => showFile(!pane.classList.contains("open")) }),
    h("div", { class: "toasts", role: "status" }));
  drawTrustChip();
  drawLive();
}

const themeButton = () => h("button", { class: "quiet theme", type: "button", onclick: switchTheme, "aria-label": "Switch between light and dark" }, "Theme");

/** The pages the map leads to beside the settings, by the heading they stand under there: the page a
 * route has, its name, what else a person may look it up by, and the routes that are part of it. */
const PAGES = {
  "": [
    { page: "home", title: "Overview", words: "home summary project" },
    { page: "trust", title: "Trust", words: "approve review" },
    { page: "checks", title: "Checks", words: "test doctor allowed credentials machine" },
    { page: "upgrade", title: "Upgrades", words: "update versions roll" },
    { page: "storage", title: "Storage", words: "disk space clean volume gc" },
  ],
  Running: [
    { page: "sessions", title: "Sessions", words: "running finished stop activity output logs", holds: ["activity", "start", "terminal"] },
    { page: "requests", title: "Requests", words: "pending waiting allow deny answer" },
    { page: "connections", title: "Connections", words: "network statistics addresses counters" },
  ],
  Library: [
    { page: "apps", title: "Apps", words: "agents" },
    { page: "bundles", title: "Bundles", words: "" },
    { page: "groups", title: "Network groups", words: "" },
    { page: "plugins", title: "Plugins", words: "stores install sign" },
  ],
};
const pageLink = (page) => `#/${page === "home" ? "" : page}`;

function drawMap() {
  const scope = route.scope ?? { kind: "project" };
  const link = (href, label, here, extra) => h("a", { href, "aria-current": here ? "page" : null }, label, extra);
  const groups = Map.groupBy(sectionsOf(scope), (section) => section.group);
  const number = (n) => h("span", { class: "count" }, n);
  const now = (...runs) => runs.map((run) => h("span", { class: "count", "data-live": run }));
  const beside = {
    trust: overview.trust && overview.trust !== "trusted" && h("span", { class: "dot", title: "Waits for you" }),
    upgrade: now("rolling"), storage: now("cleaning", "moving"), sessions: now("sessions"), requests: now("requests"),
    apps: number(allApps().length), bundles: number(overview.bundles.length), groups: number(overview.groups.length), plugins: now("acting"),
  };
  const pages = (heading) => h("section", {}, heading && h("h2", {}, heading),
    PAGES[heading].map(({ page, title, holds }) => link(pageLink(page), title, route.page === page || holds?.includes(route.page), beside[page])));
  $(".map").replaceChildren(
    pages(""), pages("Running"),
    ...[...groups].map(([group, sections]) => h("section", {}, h("h2", {}, group),
      sections.map((section) => link(linkTo(scope, section.id), section.title, route.page === "edit" && route.section === section.id)))),
    pages("Library"),
    h("section", { class: "in-map" }, themeButton()),
    h("p", { class: "version" }, overview.version));
  drawWaiting();
}

/** Read what a launch resolves for the scope on screen, now that its file is read. */
async function resolve() {
  const { scope } = route;
  const turn = drawing;
  const known = overview.apps.includes(scope.name) || (scope.kind === "here" && isTable(currentDraft()?.file.value?.app?.[scope.name]));
  const seen = scope.kind === "project" ? {} : known && ["app", "here"].includes(scope.kind) ? { app: scope.name } : undefined;
  const view = seen && (await call("effective", { project, ...seen }).catch(() => undefined));
  if (turn === drawing) resolved = view;
}

let drawing = 0;
async function drawRoute() {
  if (!token) return;
  route = readRoute();
  const turn = ++drawing;
  // A launch is waited for by the page it was asked on.
  if (route.page !== "start") begun = undefined;
  if (route.page !== "terminal") fill(false);
  showMap(false);
  showFile(false);
  $(".toasts")?.replaceChildren();
  drawMap();
  resolved = undefined;
  editing.clear();
  toldRules = new Map();
  try {
    await Promise.all([readOverview(), route.page === "edit" && draftOf(placeOf(route.scope).target)]);
    if (turn !== drawing) return;
    if (route.page === "edit") await resolve();
    if (turn !== drawing) return;
    await drawPage();
  } catch (e) {
    drawUnread(e, turn);
  }
  if (turn === drawing) drawFile();
}

/** Say in the place of the page of this `turn` why it could not be read. */
function drawUnread(e, turn) {
  if (turn !== drawing || !token) return;
  const page = $(".page");
  page?.replaceChildren(h("div", { class: "notice bad" }, h("h2", {}, "This page could not be read"), h("p", {}, coded(e.message)),
    h("button", { class: "button", type: "button", onclick: drawRoute }, "Try again")));
  if (document.activeElement === document.body) page?.focus({ preventScroll: true });
}

/** The pages that stand on what is read once, and keep what was typed in them. */
const STANDING = ["home", "trust", "apps", "bundles", "groups", "start", "upgrade"];
/** Read again what may have moved while the person was at another window, and draw the page if it did. */
async function lookAgain() {
  const turn = drawing;
  const draft = currentDraft();
  const before = draft?.file;
  try {
    const moved = await readOverview();
    await draft?.look();
    if (turn !== drawing || $("dialog[open]")) return;
    if (draft && draft.file.base === before.base) {
      if (moved || draft.file !== before) await drawSaved();
    } else if (draft || (moved && STANDING.includes(route.page))) {
      if (draft) await resolve();
      await drawPage(true);
    }
  } catch { /* What is on screen stays, and the next call tells what is wrong. */ }
}

/** Draw the page of the route, from its top unless it `stays` where it is read. What keeps it from
 * being drawn is told in its place. One that `stays` is left as it is then, and this fails. */
async function drawPage(stays = false) {
  marks = [];
  const page = $(".page");
  if (!page) return;
  const draw = { edit: drawSection, trust: drawTrust, sessions: drawSessions, start: drawStart, upgrade: drawUpgrade, storage: drawStorage, checks: drawChecks, plugins: drawPlugins, activity: () => ({ files: drawFiles, output: drawOutput, tasks: drawTasks }[route.view] ?? drawActivity)(), terminal: drawTerminal, requests: drawRequests, connections: drawConnections, apps: () => drawLibrary("app"), bundles: () => drawLibrary("bundle"), groups: () => drawLibrary("group"), import: drawImport }[route.page] ?? drawHome;
  const turn = drawing;
  let content;
  try {
    content = await draw();
  } catch (e) {
    if (stays) throw e;
    return drawUnread(e, turn);
  }
  // The person has gone to another page since, which this one must not take the place of.
  if (turn !== drawing) return;
  const { scrollTop } = page;
  const was = stays && leaveOff(page);
  page.replaceChildren(...[content].flat(Infinity).filter(Boolean));
  if (was) goOnFrom(page, was);
  // A browser asks a console a few things at once, and one it waits for in vain would hold its turn.
  left.abort();
  left = new AbortController();
  drawMarks();
  drawLive();
  // What the keyboard was on went with the page before: it goes on from this one.
  if (document.activeElement === document.body) page.focus({ preventScroll: true });
  const aim = route.field ? `s-${route.field}` : route.about === "credentials" && "check-credentials";
  if (stays) page.scrollTop = scrollTop;
  else if (aim) {
    const found = document.getElementById(aim);
    for (let up = found; up; up = up.parentElement) if (up.tagName === "DETAILS") up.open = true;
    found?.scrollIntoView({ block: "center" });
    found?.classList.add("found");
  } else page.scrollTop = 0;
}

function drawScope() {
  const { scope, section } = route;
  const kept = (to) => linkTo(to, sectionsOf(to).some(({ id }) => id === section) ? section : null);
  const option = (to, label) => h("a", { href: kept(to), "aria-current": scope.kind === to.kind ? "true" : null }, label);
  if (scope.kind === "bundle" || scope.kind === "group") {
    return h("div", { class: "scope" }, h("a", { href: `#/${scope.kind}s` }, scope.kind === "bundle" ? "Bundles" : "Network groups"), h("strong", { class: "mono" }, scope.name), exportButton(scope), h("button", { class: "quiet", type: "button", onclick: () => removeEntry(scope) }, "Delete"));
  }
  const isApp = scope.kind === "app" || scope.kind === "here";
  return h("div", { class: "scope" },
    h("div", { class: "segments", role: "group", "aria-label": "Whose settings" },
      option({ kind: "project" }, "This project"), option({ kind: "global" }, "Every project"),
      h("a", { href: isApp ? null : "#/apps", "aria-current": isApp ? "true" : null }, "One app")),
    isApp && [
      h("select", { "aria-label": "App", onchange: (e) => (location.hash = kept(scopeOfApp(e.target.value))) },
        [...new Set([scope.name, ...allApps()])].sort().map((name) => h("option", { value: name, selected: name === scope.name }, name))),
      h("div", { class: "segments", role: "group", "aria-label": "Where" }, option({ kind: "app", name: scope.name }, "Everywhere"), option({ kind: "here", name: scope.name }, "In this project")),
      h("a", { class: "button", href: `#/start/${enc(scope.name)}` }, "Start it"),
      h("a", { class: "button", href: `#/upgrade/${enc(scope.name)}` }, "Upgrade it"),
      exportButton(scope),
      scope.kind === "app" && h("button", { class: "quiet deletes", type: "button", hidden: !isSaved(scope), onclick: () => removeEntry(scope) }, "Delete"),
    ]);
}

/** What the forms of a file that is not approved say above them. */
function drawWaits({ file }) {
  const waits = file.gated && file.trust && file.trust !== "trusted";
  return h("div", { class: "waiting-trust" }, waits && h("div", { class: "notice waits" }, h("p", {}, file.trust === "changed" ? "This project changed since you approved it: a launch stops until you approve it again." : "sbx sets aside most of what this project's file asks for until you approve it."), h("a", { class: "button", href: "#/trust" }, "Review it")));
}

function drawSection() {
  const section = catalogue.sections.find(({ id }) => id === route.section);
  const { target, path, type } = placeOf(route.scope);
  const draft = drafts.get(keyOf(target));
  const slot = path.reduce((at, key) => childSlot(at, key), rootSlot(draft));
  const listed = section.id === "command" && type === "RawConfig" ? [] : section.fields;
  return [
    drawScope(),
    h("h1", {}, section.title),
    h("p", { class: "lead" }, section.summary),
    section.id === "plugins" && h("p", { class: "hint" }, "To install one or remove one, go to ", h("a", { href: "#/plugins" }, "Plugins"), "."),
    leadToChecks(section.id),
    drawWaits(draft),
    draft.asText !== undefined
      ? h("div", { class: "notice" }, h("p", {}, draft.file.value === null ? "The file does not read as TOML, so its settings cannot be shown. Correct its text on the right." : "You are editing the file as text."), draft.file.value !== null && h("button", { class: "button", type: "button", onclick: async () => { if (await leaveText(draft)) drawFile(); } }, "Back to the forms"))
      : [
        section.id === "packages" && h("div", { class: "row section-title" },
          h("button", { class: "button", type: "button", onclick: () => findTool(childSlot(slot, "packages")) }, "Find a tool…"),
          h("p", { class: "hint" }, "Looks it up among the nix packages, and adds it to the list below.")),
        section.id === "files" && ["project", "here"].includes(route.scope.kind) && h("div", { class: "row section-title" },
          h("button", { class: "button", type: "button", onclick: () => findExposed(draft, childSlot(childSlot(slot, "fs"), "deny"), route.scope.name) }, "Find files to close…"),
          h("p", { class: "hint" }, "Looks through the project for environment files, keys and credentials.")),
        drawFields(type, slot, [], listed),
      ],
  ];
}

/** What a sandbox gets, a line for each kind of thing, from what a launch resolves for the project or
 * for one app. Of an app, what it adds is told apart from what it takes from the project. */
function drawSums(view, scope) {
  const all = (name) => view[name].length + (view[`${name}_inherited`] ?? 0);
  const rules = view.network?.Allowlist;
  const mode = networkMode(view.network);
  const say = {
    none: "No network", shared: "This machine's network, unfiltered",
    deny: `Only what is allowed: ${count(rules?.allow.length ?? 0, "rule")}`,
    ask: `Asks you, past ${count(rules?.allow.length ?? 0, "allowed rule")}`,
    allow: `Everything but ${count(rules?.deny.length ?? 0, "refused rule")}`,
  }[mode];
  const closed = view.fs_deny.length + view.fs_scan.length;
  const desktop = [{ None: null, Offscreen: "hidden display", Wayland: "windows on your desktop" }[view.gui], view.gpu && "graphics card", view.audio && "sound and microphone", view.dbus && "desktop services"].filter(Boolean);
  const sums = [
    ["Network", "network", say + (view.forward.length ? `, ${count(view.forward.length, "port")} opened to this machine` : "")],
    ["Files", "files", `The project, ${all("binds") ? count(all("binds"), "shared path") : "nothing else of this machine"}${closed ? `, ${count(closed, "closed path")}` : ""}`],
    ["Programs", "programs", { off: "Any program may run", observe: "Any program may run, and is listed", enforce: `Any but ${count(view.proc.deny.length, "refused program")}`, ask: "Asks you before a new program runs" }[view.proc.mode] ?? view.proc.mode],
    ["Credentials", "credentials", [all("secrets") && count(all("secrets"), "credential") + " added to requests", view.ssh_agent.length && count(view.ssh_agent.length, "SSH key")].filter(Boolean).join(", ") || "None"],
    ["Packages", "packages", all("packages") ? count(all("packages"), "package") : "None of its own"],
    ["Desktop", "desktop", desktop.length ? desktop.join(", ").replace(/^./, (c) => c.toUpperCase()) : "None"],
    ["Tasks", "tasks", all("tasks") ? count(all("tasks"), "task") : "None"],
  ];
  return h("div", { class: "sums" }, sums.map(([label, section, text]) => h("a", { href: linkTo(scope, section) }, h("b", {}, label), h("span", {}, text))));
}

/** Addresses the sandboxes of the project asked for, for the person to decide on: `lead` says which
 * they are, and `says` what is told of each. */
function drawAddresses({ hosts, more }, title, lead, says, others = "#/connections") {
  if (!hosts.length) return null;
  const id = freshId();
  const line = (one) => {
    const { host, app } = one;
    const to = `https://${host.includes(":") ? `[${host}]` : host}`;
    return h("li", {},
      h("span", {}, h("code", {}, host), h("small", {}, `${says(one)}${app ? ` in ${app}` : ""}`)),
      h("a", { class: "button", "aria-label": `Check it: ${host}${app ? ` in ${app}` : ""}`, href: `#/checks/site/${enc(app || "-")}/${enc(to)}` }, "Check it"),
      h("a", { class: "button", "aria-label": `Set a rule: ${host}${app ? ` in ${app}` : ""}`, href: linkTo(app ? scopeOfApp(app) : { kind: "project" }, "network") }, "Set a rule"));
  };
  return h("section", { class: "notice named", "aria-labelledby": id },
    h("h2", { id }, title),
    h("p", {}, lead),
    h("ul", {}, hosts.map(line)),
    more > 0 && h("p", {}, h("a", { href: others }, `See ${more} more among the connections`)));
}

/** Tell on the overview what waits for an answer in this project. What waits in another is in the
 * top bar alone, with what a session whose project is not known asks. */
function drawAsked() {
  const box = $(".page .awaits");
  if (!box || !live) return;
  const waiting = [...parkedCards().values()].filter(({ session }) => sessionOf(session)?.project === project);
  const rows = waiting.slice(0, 3).map(({ session, to, program }) => [to, nameOf(session), Boolean(program)]);
  redraw(box, [rows, waiting.length], () => waiting.length > 0 && h("section", { class: "notice waits named", "aria-label": "Waiting for your answer" },
    h("h2", {}, "Waiting for your answer"),
    h("ul", {}, rows.map(([to, name, program]) => h("li", {}, h("span", {}, h("code", {}, to), h("small", {}, `${name} ${program ? "stopped before it starts it" : "asks to reach it"}`))))),
    h("a", { class: "button", href: "#/requests" }, waiting.length > rows.length ? `Answer all ${waiting.length}` : "Answer")));
}

async function drawHome() {
  const [view, unruled, fresh] = await Promise.all([
    call("effective", { project }),
    // The page is of what a sandbox gets, and is shown without what an earlier one asked for.
    ...["unruled", "fresh"].map((what) => call(what, { project }).catch(() => ({ hosts: [] }))),
  ]);
  const warnings = [...new Set([...overview.warnings, ...view.warnings])];
  return [
    h("div", { class: "titled" }, h("h1", {}, project.split("/").pop() || "/"), h("a", { class: "button", href: "#/start" }, "Start a session")),
    h("p", { class: "lead" }, "What a sandbox started from this folder gets, once the settings of this project and of every project are put together."),
    overview.trust && overview.trust !== "trusted" && h("div", { class: "notice waits" },
      h("h2", {}, overview.trust === "changed" ? "This project's settings changed since you approved them" : "This project's settings wait for your approval"),
      h("p", {}, overview.trust === "changed" ? "A launch stops until you approve them again. Below is what applies without them." : "Until then sbx sets aside what they ask for. Below is what applies without them."),
      h("a", { class: "button", href: "#/trust" }, "Review them")),
    h("div", { class: "awaits" }),
    drawAddresses(unruled, "Refused by default", "No rule is about these addresses. Allow, deny or mute one, and it leaves this list.", ({ times }) => `Refused ${count(times, "time")}`),
    drawAddresses(fresh, "Reached for the first time", "No session of this project went there before, and no rule names these addresses. Each leaves this list after a day, or once a rule names it.", ({ ago: since }) => `First reached ${ago(since)}`, "#/connections/new"),
    h("div", { class: "two" },
      h("div", {},
        drawSums(view, { kind: "project" }),
        warnings.length > 0 && h("details", { class: "more section-title" }, h("summary", {}, count(warnings.length, "warning")), h("ul", { class: "notice" }, warnings.map((line) => h("li", {}, line))))),
      h("section", { "aria-label": "Apps" },
        h("h2", { class: "section-title" }, "Apps"),
        // What runs comes first, for the others may be behind a button.
        allApps().length
          ? firstOf(allApps().sort((a, b) => Boolean(runningOf(b)) - Boolean(runningOf(a))).map((name) => appRow(name, view.apps)), "app")
          : h("p", { class: "lead" }, "No app is installed yet. ", h("a", { href: "#/apps" }, "Add the first one")))),
  ];
}

/** The apps the project's own file declares, with the ones added there and not saved. */
const appsHere = () => [...overview.here, ...Object.keys(drafts.get("project/")?.value.app ?? {})];
const allApps = () => [...new Set([...overview.apps, ...appsHere()])].sort();
/** Where the settings of an app are: in its own file, or in the one of the project when that is all there is. */
const scopeOfApp = (name) => ({ kind: !overview.apps.includes(name) && appsHere().includes(name) ? "here" : "app", name });
const nameLink = (scope) => h("a", { href: linkTo(scope, null) }, scope.name, scope.kind === "here" && h("small", {}, " in this project alone"));

/** How many sessions of the app `name` run now, in words, the ones of this project first. */
function runningOf(name) {
  const its = (live?.sessions ?? []).filter((session) => session.app === name);
  const here = its.filter((session) => session.project === project).length;
  return [here && `${here} running`, its.length > here && `${its.length - here} running elsewhere`].filter(Boolean).join(", ");
}

/** An app: what it starts, whether it runs now, and what can be done with it. `apps` holds the command
 * of each app a launch knows: one that is not saved yet is not there. */
function appRow(name, apps) {
  const scope = scopeOfApp(name);
  const known = apps.find((app) => app.name === name);
  return h("div", { class: "app", "data-app": name },
    h("div", {}, nameLink(scope), h("a", { class: "runs", href: "#/sessions", hidden: true }),
      h("small", {}, known?.cmd ? h("span", { class: "starts" }, "Starts ", h("code", {}, known.cmd)) : known ? ["It has no command to start. ", h("a", { href: linkTo(scope, "command") }, "Give it one")] : "Not saved yet")),
    known?.cmd && h("a", { class: "button", href: `#/start/${enc(name)}`, "aria-label": `Start ${name}` }, "Start"),
    known && h("a", { class: "button", href: `#/upgrade/${enc(name)}`, "aria-label": `Upgrade ${name}` }, "Upgrade"));
}

/** Tell on the rows of the apps which of them run now. */
function drawRunning() {
  for (const row of document.querySelectorAll(".page [data-app]")) {
    const words = runningOf(row.dataset.app);
    const link = $(".runs", row);
    link.hidden = !words;
    if (link.textContent !== words) link.textContent = words;
  }
}

const LIBRARY = {
  app: { title: "Apps", lead: "A program sbx starts by its name, in a sandbox of its own: sbx app run name.", names: allApps, one: "app", placeholder: "my-app" },
  bundle: { title: "Bundles", lead: "Packages, network rules and settings that several apps share. An app names the ones it uses.", names: () => overview.bundles, one: "bundle", placeholder: "my-tool" },
  group: { title: "Network groups", lead: "Destinations under one name. A rule reaches them all as @name.", names: () => overview.groups, one: "network group", placeholder: "my-hosts" },
};
async function drawLibrary(kind) {
  const { title, lead, names, one, placeholder } = LIBRARY[kind];
  const apps = kind === "app" && (await call("effective", { project })).apps;
  const list = h("div", { class: apps ? "apps" : "names" });
  const at = (name) => (kind === "app" ? scopeOfApp(name) : { kind, name });
  const input = h("input", { class: "mono", "aria-label": `Filter, or name a new ${one}`, placeholder: names().length ? `Filter, or name a new ${one}` : placeholder, spellcheck: "false", "data-adds": "", oninput: () => draw() });
  const create = h("button", { class: "button" }, "Create");
  const draw = () => {
    const wanted = input.value.trim().toLowerCase();
    list.replaceChildren(...names().filter((name) => name.toLowerCase().includes(wanted)).map((name) => (apps ? appRow(name, apps) : nameLink(at(name)))));
    drawRunning();
    create.disabled = !wanted || names().includes(input.value.trim());
  };
  draw();
  return [
    h("h1", {}, title), h("p", { class: "lead" }, lead),
    h("form", { class: "row section-title", onsubmit: (e) => { e.preventDefault(); const name = input.value.trim(); if (name) location.hash = linkTo(at(name), null); } }, input, create, h("a", { class: "button", href: "#/import" }, "Import…")),
    list,
  ];
}

async function removeEntry(scope) {
  const draft = drafts.get(keyOf(placeOf(scope).target));
  const { one } = LIBRARY[scope.kind];
  let whole = false;
  if (draft.file.exists) {
    const { notes, home } = await call("leaves", { project, target: draft.target }).catch((e) => ({ notes: [`What still uses it could not be told: ${e.message}`] }));
    const sure = await ask(`Delete the ${one} ${scope.name}?`, [`This deletes ${draft.file.path}. It cannot be undone.`, ...notes.map((note) => coded(note[0].toUpperCase() + note.slice(1)))], "Delete",
      home && "Delete its home too: its tools, its settings, its history and its logins, in every project");
    if (!sure) return;
    whole = sure.also;
  }
  try {
    if (whole) {
      await clean(project, false, { what: "app", app: scope.name, file: draft.file.base });
      drafts.delete(keyOf(draft.target));
      return;
    }
    draft.file.exists && (await call("remove", { project, target: draft.target, base: draft.file.base }));
  } catch (e) {
    return inform("Nothing was deleted", [e.message]);
  }
  drafts.delete(keyOf(draft.target));
  location.hash = `#/${scope.kind}s`;
  // The page this turns to says what of it could not be read.
  await readAgain(readOverview);
  toast("Deleted");
}

// ---------------------------------------------------------------- bringing files in, and giving them out

/** The files chosen to be brought in, kept while the page shows another one. */
let brought = [];
const SHAPES = { app: "App", bundle: "Bundle", group: "Network group" };

/** Whether there is an app, a bundle or a network group to give out or to delete. The settings a
 * project adds to an app that has its own file are no app by themselves. */
const isSaved = (scope) => (scope.kind === "here" ? overview.here.includes(scope.name) && !overview.apps.includes(scope.name) : Boolean(drafts.get(keyOf(scope))?.file.exists));
const exportButton = (scope) => h("button", { class: "quiet exports", type: "button", hidden: !isSaved(scope), onclick: (e) => exportEntry(scope, e.target) }, "Export");

/** Give one out as a file, which the browser puts where it puts what it downloads. */
async function exportEntry(scope, button) {
  button.disabled = true;
  try {
    // An app of the project alone is a table of its file, and is given out as the file it would have.
    const target = { kind: scope.kind === "here" ? "app" : scope.kind, name: scope.name };
    const { file, text, notes } = await call("export", { project, target });
    const address = URL.createObjectURL(new Blob([text], { type: "application/toml" }));
    h("a", { href: address, download: file }).click();
    setTimeout(() => URL.revokeObjectURL(address), 60000);
    if (notes.length) inform(`${file} lacks a part of it`, notes);
    else toast(currentDraft()?.touched ? `${file} is exported as it is saved, without your last changes.` : `${file} is exported.`);
  } catch (error) {
    inform("Nothing was exported", [error.message]);
  }
  button.disabled = false;
}

/** The text of a file, which has to be UTF-8: read otherwise, it would be written changed. */
async function readFile(file) {
  const name = file.name.replace(/\.toml$/i, "");
  try {
    return { name, text: new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer()) };
  } catch {
    return { name, unreadable: "It is not UTF-8 text, so it is none of these." };
  }
}

function drawImport() {
  const list = h("div", { class: "entries" });
  const said = h("div", { role: "status" });
  const go = h("button", { class: "button primary", type: "button", onclick: () => bringIn() });
  const all = h("div", { class: "row import" }, go, said);
  let turn = 0;

  const input = h("input", { class: "unseen", type: "file", multiple: true, accept: ".toml", onchange: async () => { await take([...input.files]); input.value = ""; } });
  const drop = h("div", { class: "drop",
    ondragover: (e) => { e.preventDefault(); drop.classList.add("over"); },
    ondragleave: () => drop.classList.remove("over"),
    ondrop: (e) => { e.preventDefault(); drop.classList.remove("over"); take([...e.dataTransfer.files]); } },
  h("label", { class: "button" }, "Choose files…", input), h("p", { class: "hint" }, "or drop them here"));

  const take = async (files) => {
    const read = await Promise.all(files.map(readFile));
    // A file chosen again takes the place of the one read before.
    brought = [...brought.filter(({ from }) => !files.some((file) => file.name === from)), ...read.map((file, i) => ({ from: files[i].name, ...file }))];
    await look();
  };
  /** Ask what each file is and what it would change, and draw it. */
  const look = async () => {
    const mine = ++turn;
    const sound = brought.filter(({ unreadable }) => !unreadable);
    try {
      const { files } = sound.length ? await call("import", { project, files: sound.map(({ name, text }) => ({ name, text })), write: false }) : { files: [] };
      if (mine !== turn) return;
      sound.forEach((file, i) => (file.told = files[i]));
      draw();
    } catch (error) {
      if (mine !== turn) return;
      draw();
      say(said, unread(error.message));
    }
  };
  const fits = ({ unreadable, told: about }) => !unreadable && about && !about.unfit && !about.outcome.refused.length;
  const draw = () => {
    // What had the focus has it again, on what is drawn in its place.
    const held = brought.find(({ el }) => el?.contains(document.activeElement));
    const on = held && ["input", "summary", "button"].find((tag) => document.activeElement.matches(tag));
    for (const file of brought) file.el = drawBrought(file);
    list.replaceChildren(...brought.map(({ el }) => el));
    if (on) $(on, held.el)?.focus({ preventScroll: true });
    const bad = brought.filter((file) => !fits(file)).length;
    go.hidden = !brought.length;
    go.disabled = bad > 0;
    go.textContent = brought.length === 1 ? "Import it" : `Import the ${brought.length} files`;
    say(said, bad > 0 && brought.length > 1 && h("span", {}, `${count(bad, "file")} cannot be imported. Leave ${bad === 1 ? "it" : "them"} out to import the others.`));
  };
  const drawBrought = (file) => {
    const { name, unreadable, told: about } = file;
    const id = freshId();
    const wrong = unreadable ?? about?.unfit;
    const { outcome } = about ?? {};
    const same = about?.replaces && !outcome?.changed;
    const what = wrong ? "Cannot be imported" : about && [SHAPES[about.kind], same ? "the same as the one here" : about.replaces ? "takes the place of the one here" : "new"].join(", ");
    // The load says of a group that is not here what is told of all of them at once.
    const apart = (note) => !about.missing.some(({ kind, name }) => kind === "group" && note.includes(`undefined group \`@${name}\``));
    const notes = outcome ? [...outcome.faults, ...outcome.notes.filter(apart)] : [];
    return h("details", { class: "entry", open: file.el?.open ?? true },
      h("summary", {}, h("b", {}, name), h("span", { class: `about${wrong || outcome?.refused.length ? " bad" : ""}` }, what)),
      h("div", { class: "inside" },
        wrong && h("div", { class: "notice bad" }, h("p", { class: "as-said" }, coded(wrong[0].toUpperCase() + wrong.slice(1)))),
        !unreadable && h("div", { class: "field" }, h("div", { class: "field-head" }, h("label", { for: id }, "Its name here")),
          h("input", { id, class: "mono", type: "text", value: name, autocomplete: "off", autocapitalize: "off", spellcheck: "false", onchange: (e) => { file.name = e.target.value.trim(); look(); } })),
        about?.missing?.length > 0 && h("div", { class: "notice waits" },
          h("p", {}, "It names what is not here: ", about.missing.map(({ kind, name }, i) => [i > 0 && ", ", `the ${kind === "group" ? "network group" : kind} `, h("code", {}, name)]), "."),
          h("p", {}, about.missing.some(({ kind }) => kind === "bundle") && "An app does not start without its bundles. ", about.missing.some(({ kind }) => kind === "group") && "A rule that names a group allows nothing without it. ", outcome.refused.length ? "Choose the files that hold them too." : "Choose the files that hold them too, or import them later.")),
        outcome?.refused.length > 0 && h("div", { class: "notice bad" }, told("This cannot be saved", outcome.refused)),
        notes.length > 0 && h("div", { class: "notice" }, told("Note", notes)),
        about?.brings?.length > 0 && [h("h3", {}, about.kind === "group" ? "Its destinations" : "What it brings"), h("ul", { class: "brings" }, about.brings.map((line) => h("li", {}, line)))],
        about?.replaces && outcome?.changed && [h("h3", {}, "What changes in the one here"), h("pre", { class: "toml diff" }, drawDiff(outcome.diff))],
        h("div", { class: "row end" }, h("button", { class: "button", type: "button", onclick: async () => { brought = brought.filter((other) => other !== file); await look(); ($("summary", list) ?? input).focus(); } }, "Leave it out"))));
  };
  const bringIn = async () => {
    go.disabled = true;
    const files = brought.map(({ name, text, told: { base } }) => ({ name, text, base }));
    let done;
    try {
      done = await call("import", { project, files, write: true });
    } catch (error) {
      await look();
      return say(said, unread(error.message));
    }
    const { written, stops, notes, failed } = done;
    brought = brought.filter((file) => !written.some(({ kind, name }) => kind === file.told.kind && name === file.name));
    const apps = written.filter(({ kind }) => kind === "app");
    const [first] = apps.length ? apps : written;
    if (!failed) location.hash = written.length === 1 || apps.length === 1 ? linkTo(first, null) : `#/${first.kind}s`;
    const why = await readAgain(() => Promise.all([...written.map((target) => drafts.get(keyOf(target))?.look()), failed && look(), readOverview()]));
    // Another page this turned to says what of it could not be read.
    const lines = [failed && `${failed.name} was not imported: ${failed.why}`, ...stops.map((stop) => `A launch now stops: ${stop}`), ...notes, failed && notRead(why)].filter(Boolean);
    if (lines.length) inform(failed ? `Imported ${written.length} of ${files.length}` : "Imported", lines);
    else toast(written.length === 1 ? `${first.name} is imported.` : `${written.length} files are imported.`);
  };
  draw();
  if (brought.length) setTimeout(look);
  return [
    h("h1", {}, "Import"),
    h("p", { class: "lead" }, "Brings in apps, bundles and network groups from the files an export makes. Choose an app together with the bundles and the groups it names."),
    drop, all, list,
  ];
}

async function drawTrust() {
  let review;
  if (overview.trust) review = await call("review", { project });
  if (!review) {
    return [h("h1", {}, "Trust"), h("p", { class: "lead" }, "This project has no settings file, so there is nothing to approve. What you save from here is approved as you save it.")];
  }
  const unsaved = drafts.get("project/")?.touched;
  const approve = async (e) => {
    e.target.disabled = true;
    try {
      await call("approve", { project, digest: review.digest });
    } catch (error) {
      inform("Nothing was trusted", [error.message]);
      return drawPage();
    }
    const why = await refreshTrust();
    e.target.disabled = false;
    tellDone("Trusted", [notRead(why)]);
  };
  const revoke = async () => {
    if (!(await ask("Take back your approval?", "sbx will set this project's settings aside again until you approve them.", "Take it back"))) return;
    try {
      await call("revoke", { project });
    } catch (error) {
      return inform("Nothing changed", [error.message]);
    }
    tellDone("Your approval is taken back", [notRead(await refreshTrust())]);
  };
  if (review.state === "trusted") {
    return [
      h("h1", {}, "Trust"),
      h("p", { class: "lead" }, "You approved the settings of this project as they are. After a change made outside this page, a launch stops until you approve them again."),
      h("ul", { class: "notice" }, review.files.map(({ name }) => h("li", {}, h("code", {}, name)))),
      h("div", { class: "row end" }, h("button", { class: "button", type: "button", onclick: revoke }, "Take back your approval")),
    ];
  }
  return [
    h("h1", {}, review.approved_before ? "Changed since you approved it" : "Approve this project's settings"),
    h("p", { class: "lead" }, review.approved_before ? "A launch stops until you approve these files again. Approving lets a sandbox started from this project have what is below." : "Whoever wrote these files chose what is below. Approving lets a sandbox started from this project have it."),
    review.fault && h("div", { class: "notice bad" }, h("h2", {}, "What it grants cannot be told"), h("p", {}, review.fault)),
    review.stops.length > 0 && h("div", { class: "notice bad" }, h("h2", {}, "Once approved, a launch would stop"), h("ul", {}, review.stops.map((stop) => h("li", {}, stop)))),
    h("h2", { class: "section-title" }, "What it grants"),
    review.grants?.length ? drawGrants(review.grants) : h("p", { class: "lead" }, review.fault ? "Read the text below." : "Nothing more than what applies today."),
    h("h2", { class: "section-title" }, review.approved_before ? "What changed" : "What is in the files"),
    review.files.map((file) => h("div", { class: "end" }, h("h3", { class: "mono" }, file.name),
      file.diff.length
        ? h("pre", { class: "toml diff" }, file.known ? drawDiff(file.diff) : file.text.replace(/\n$/, "").split("\n").map(tomlLine))
        : h("p", { class: "help" }, file.same ? "The same as when you approved it." : file.known ? "An empty file you approved, and it is no longer there." : "An empty file."))),
    unsaved && h("p", { class: "hint end" }, "The changes you have not saved are not part of this."),
    h("div", { class: "row end" }, h("button", { class: "button primary", type: "button", onclick: approve }, "Trust these contents")),
  ];
}
/** Read again what stands on whether the project is approved: why that could not be, if so. */
async function refreshTrust() {
  const why = await readAgain(() => Promise.all([readOverview(), drafts.get("project/")?.look()]));
  if (!why && (route.page === "edit" || STANDING.includes(route.page))) await drawRoute();
  return why;
}

// ---------------------------------------------------------------- what runs, and what waits

/** What the sessions said last, and why they could not be asked since. */
let live;
let lost;
let listening;
let turnOfLive = 0;

/** The project of each session seen running, which what it leaves behind is filed under. */
const projects = new Map();
const projectOf = (pid, start) => projects.get(`${pid}/${start}`) ?? project;

/** Ask the sessions what they run and hold, now and again after a while. */
async function listen() {
  clearTimeout(listening);
  const turn = ++turnOfLive;
  try {
    const now = await call("live", {}, AbortSignal.timeout(ANSWERS_WITHIN));
    if (turn !== turnOfLive) return;
    live = now;
    for (const { pid, start, project: of } of live.sessions) projects.set(`${pid}/${start}`, of);
    lost = undefined;
  } catch (e) {
    if (turn !== turnOfLive || !token) return;
    lost = e.message;
  }
  drawLive();
  listening = setTimeout(listen, lost || document.hidden ? 10000 : 2000);
}

const span = (seconds) => {
  const [n, unit] = seconds < 60 ? [seconds, "s"] : seconds < 3600 ? [seconds / 60, "min"] : seconds < 86400 ? [seconds / 3600, "h"] : [seconds / 86400, "d"];
  return `${Math.floor(n)} ${unit}`;
};

function drawWaiting() {
  const waiting = live ? parkedCards().size : 0;
  // A session that does not answer may have something waiting, so it is told wherever a count is.
  const silent = live?.unread.length ?? 0;
  const number = (name, n) => { const at = $(`[data-live="${name}"]`); if (at) at.replaceChildren(n ? String(n) : ""); };
  number("sessions", live?.sessions.length);
  for (const run of ["rolling", "cleaning", "moving", "acting"]) number(run, live?.[run] && (live[run].ended ? "ended" : "under way"));
  number("requests", waiting || ((silent || lost) && "?"));
  $('[data-live="requests"]')?.classList.toggle("waits", waiting + silent > 0 || Boolean(lost));
  const chip = $(".asks");
  const words = [
    waiting && (waiting === 1 ? "1 request waits for you" : `${waiting} requests wait for you`),
    silent && (silent === 1 ? "1 session does not answer" : `${silent} sessions do not answer`),
  ].filter(Boolean).join(", ");
  if (chip && chip.dataset.words !== words) {
    chip.dataset.words = words;
    chip.hidden = !words;
    chip.replaceChildren(h("span", {}, words), h("b", { "aria-hidden": "true" }, waiting ? `${waiting} waiting` : `${silent} silent`));
  }
  // Said by the page once it is drawn, for the tabs and the history to be told apart.
  // An app and a bundle may have one name.
  const { kind, name } = route.scope ?? {};
  const whose = { global: "every project", app: `${name} app`, here: `${name} app in this project`, bundle: `${name} bundle`, group: `${name} network group` }[kind];
  const page = [...new Set([$(".page h1")?.textContent, whose, project.split("/").pop()])].filter(Boolean).join(", ");
  document.title = `${waiting || silent || lost ? `(${waiting || "?"}) ` : ""}${page ? `${page} (sbx)` : "sbx"}`;
}

/** The parts of a live page already drawn, by what each is about. They are changed in place, so
 * that what a person is reading, or about to press, stays where it is. */
const drawn = new Map();
/** When what is on screen has stood still long enough to be what a click was meant for. */
let steadyFrom = 0;

/** Say on every page that the console does not answer, or that the data is not where it reads it,
 * for as long as that lasts. */
function drawStrip() {
  const strip = $(".strip");
  if (!strip) return;
  // What shows what runs says it beside that.
  const silent = !$(".live") && lost;
  const { how, why } = silent ? {} : live?.moved ?? {};
  strip.hidden = !silent && !how;
  // Storage is where the link leads.
  const leads = how && how !== "elsewhere" && route.page !== "storage";
  say(strip, silent ? coded(silent) : how && coded(why), leads && h("a", { href: "#/storage" }, "See what can be done"));
}

function drawLive() {
  drawWaiting();
  drawStrip();
  drawRunning();
  drawAsked();
  terminalHead?.();
  const box = $(".live");
  if (!box) return;
  if (!live) {
    box.replaceChildren(h("p", { class: "lead" }, lost ?? "Asking the sessions…"));
    return;
  }
  // The route is of the next page before that page is drawn.
  const ofSessions = box.dataset.of === "sessions";
  const now = ofSessions ? new Map(live.sessions.map((s) => [`${s.pid}/${s.start}`, s])) : parkedCards();
  const make = ofSessions ? sessionCard : parkedCard;
  let moved = !$(".cards", box);
  if (moved) box.replaceChildren(h("div", { class: "above" }), h("div", { class: "cards" }), h("div", { class: "below" }));
  const cards = $(".cards", box);
  for (const [key, card] of drawn) {
    if (now.has(key)) continue;
    if (card.el.contains(document.activeElement)) $(".page").focus({ preventScroll: true });
    card.el.remove();
    drawn.delete(key);
    moved = true;
    if (ofSessions) readFinished();
  }
  for (const [key, of] of now) {
    let card = drawn.get(key);
    if (!card) {
      card = make(of);
      drawn.set(key, card);
      cards.append(card.el);
      moved = true;
    }
    moved = card.update(of) || moved;
  }
  if (moved) steadyFrom = performance.now() + 500;
  const above = $(".above", box);
  const whole = JSON.stringify([!live.unread.length, live.starting, live.terminals.map(({ id, over }) => [id, over])]);
  if (moved || above.dataset.whole !== whole) {
    above.dataset.whole = whole;
    above.replaceChildren(...[ofSessions ? aboveSessions(now) : aboveRequests(now)].flat().filter(Boolean));
  }
  $(".below", box).replaceChildren(...[
    lost && h("div", { class: "notice bad" }, h("p", {}, `This may be out of date. ${lost}`)),
    ...live.unread.map(({ session, why }) => h("div", { class: "notice bad" }, h("p", {}, `${nameOf(session)} did not say what it has waiting (${why}). It may be stopped or stuck.`))),
  ].filter(Boolean));
}

/** The session that runs as `pid`. One that is named with its `start` is that one or none: the pid
 * may have been given to another since. */
const sessionOf = (pid, start) => live?.sessions.find((s) => s.pid === pid && (start === undefined || s.start === start));
const nameOf = (pid, start) => sessionOf(pid, start)?.name ?? `Session ${pid}`;

function drawRequests() {
  drawn.clear();
  return [h("h1", {}, "Requests"), h("p", { class: "lead" }, "What a sandbox has stopped on until you answer."), h("div", { class: "live", "data-of": "requests" })];
}

/** What waits, one card per destination of a session and one per program. */
function parkedCards() {
  const cards = new Map();
  for (const request of live.requests) {
    const to = `${request.host.includes(":") ? `[${request.host}]` : request.host}:${request.port}`;
    const key = `${request.session}/${to}`;
    if (!cards.has(key)) cards.set(key, { session: request.session, to, requests: [] });
    cards.get(key).requests.push(request);
  }
  for (const program of live.programs) cards.set(`${program.session}/${program.start}/${program.id}`, { session: program.session, to: program.rules.name ?? program.path, program });
  return cards;
}
const idsOf = (parked) => (parked.program ? [parked.program.id] : parked.requests.map(({ id }) => id));

/** What answering `parked` sends: the ids on screen, what the session is to remember, and for how long. */
function answersTo(parked, hold, width) {
  const { program } = parked;
  const seconds = hold === "hour" ? 3600 : null;
  if (program) return [{ kind: "program", pid: program.session, start: program.start, id: program.id, remember: hold === "once" ? null : width, seconds }];
  return parked.requests.map(({ id }) => ({ kind: "request", id, remember: hold !== "once", seconds }));
}

async function decide(parked, allow, hold, buttons, width) {
  if (performance.now() < steadyFrom) return;
  for (const button of buttons) button.disabled = true;
  const sent = parked.flatMap((of) => answersTo(of, hold, width).map((item) => ({ item, about: of.to })));
  const session = sessionOf(parked[0].session);
  try {
    const { outcomes, rule } = await call("answer", { allow, always: hold === "always", parked: sent.map(({ item }) => item) });
    const told = (what) => [...new Set(outcomes.map((of, i) => of[what] && `${sent[i].about}: ${of[what]}.`).filter(Boolean))];
    const [missed, notes] = [told("why"), told("note")];
    if (rule && !rule.already) offerRule(rule, { to: parked[0].program?.rules[width] ?? parked[0].to, allow, session, missed });
    else if (missed.length) inform(outcomes.some(({ answered }) => answered) ? "Not everything was answered" : "Nothing was answered", [...missed, ...notes]);
    else if (notes.length) inform(allow ? "Allowed" : "Denied", notes);
    else toast(`${allow ? "Allowed" : "Denied"} ${parked.length === 1 ? parked[0].to : `all ${parked.length}`}${rule ? ". Later launches already answer this way." : ""}`);
  } catch (e) {
    inform("The answer did not go through", [e.message]);
  }
  for (const button of buttons) button.disabled = false;
  await listen();
}

/** Write a rule that was shown, for `to`. `still` says how things are when it could not be. */
async function saveRule(rule, { to, allow, still }) {
  let written;
  try {
    written = await call("apply", { project: rule.project, target: { kind: "project" }, base: rule.base, text: rule.text, trust: true });
  } catch (e) {
    return inform("The rule was not saved", [e.message, still].filter(Boolean));
  }
  const said = [...written.stops.map((stop) => `A launch now stops: ${stop}`), ...written.notes.filter((note) => !rule.notes.includes(note))];
  if (!written.trusted) said.unshift("A launch stops until you approve the project's config.");
  if (rule.project === project) {
    if (drafts.get("project/")?.touched) said.push("What you changed on this project's pages and did not save was made from the file as it was. Load the file again there before you save.");
    const why = await refreshTrust();
    if (why) said.push(notRead(why));
  }
  if (said.length) inform(written.trusted ? "The rule is saved" : "The rule is saved, and not trusted", said);
  else toast(`Saved. Later launches ${allow ? "allow" : "deny"} ${to}.`);
}

/** What writing a rule does to the file it goes in. */
const ruleShown = (rule) => [
  h("p", { class: "mono" }, rule.path),
  h("pre", { class: "toml diff" }, drawDiff(rule.diff)),
  told("A launch would stop", rule.stops, true),
  told("Note", rule.notes),
  rule.grants?.length > 0 && h("div", {}, h("h3", {}, "What this change grants"), drawGrants(rule.grants)),
];

/** Whether what `at` leads to is of one project, and not of the machine. */
const ofProject = ({ trust, scope }) => Boolean(trust) || ["project", "here"].includes(scope.kind);
/** Go where the person can act on what leaves no rule to offer, in the project at `path`. */
async function goAbout(at, path) {
  const { trust, scope, section, field } = at;
  try {
    if (path !== project && ofProject(at) && !(await openProject(path))) return;
    location.hash = trust ? "#/trust" : `${linkTo(scope, section)}${field ? `/${field}` : ""}`;
  } catch (e) {
    inform("This project could not be opened", [e.message]);
  }
}
const goLabel = ({ trust }) => (trust ? "Review the project" : "Open those settings");

/** The rule that has later launches answer as was just done, shown before it is written, or why there is none. */
function offerRule(rule, { to, allow, session, missed }) {
  const until = `${allow ? "allowed" : "denied"} until this session ends.`;
  const close = (label) => h("button", { class: "button", type: "button", onclick: () => box.close() }, label);
  const act = (label, does) => h("button", { class: "button primary", type: "button", onclick: async (e) => { e.target.disabled = true; await does(); box.close(); } }, label);
  const save = () => saveRule(rule, { to, allow, still: `${to} is ${until}` });
  const id = freshId();
  const box = h("dialog", { class: "rule", "aria-labelledby": id, onclose: () => box.remove() }, h("div", { class: "ask" }, rule.why
    ? [
      h("h2", { id }, "Not saved for later launches"),
      h("p", {}, `${to} is ${until}`),
      h("p", {}, `No rule was offered: ${rule.why}.`),
      missed.length > 0 && h("ul", {}, missed.map((line) => h("li", {}, line))),
      h("div", { class: "row" }, close("Close"), rule.at && (session || !ofProject(rule.at)) && act(goLabel(rule.at), () => goAbout(rule.at, session?.project))),
    ]
    : [
      h("h2", { id }, `Always ${allow ? "allow" : "deny"} ${to}?`),
      h("p", {}, `It is ${until} Save this rule for later launches${session ? ` of ${session.name}` : ""} to answer the same way.`),
      missed.length > 0 && h("ul", {}, missed.map((line) => h("li", {}, line))),
      ruleShown(rule),
      h("div", { class: "row" }, close("Not now"), act("Save the rule", save)),
    ]));
  document.body.append(box);
  box.showModal();
}

/** A dialog opened before what it tells is known. `top` stays, and `fill` changes what is under it.
 * A button does what it is for and closes the dialog, or leaves it open when that gives false. */
function laterDialog(id, top) {
  const body = h("div", { class: "ask" });
  const box = h("dialog", { class: "rule", "aria-labelledby": id, onclose: () => box.remove() }, body);
  const button = (label, does, main) => h("button", { class: main ? "button primary" : "button", type: "button", onclick: async (e) => {
    e.target.disabled = true;
    if (await does() !== false) box.close();
    else e.target.disabled = false;
  } }, label);
  const fill = (...parts) => {
    body.replaceChildren(...[top, parts].flat(Infinity).filter(Boolean));
    // What it tells is read from its top, wherever its buttons are.
    if (box.open) $(".row button", body).focus({ preventScroll: true });
  };
  return {
    body, button, fill,
    close: () => button("Close", () => {}),
    open() { document.body.append(box); box.showModal(); },
  };
}

/** What each part of an exchange is, by the word its session has for it. */
const PARTS = {
  "req-head": "Request", injected: "Added by sbx", "req-body": "Body of the request", "res-head": "Answer", "res-body": "Body of the answer",
  "ws-up": "Sent over the WebSocket", "ws-down": "Received over the WebSocket",
};
/** Why there is nothing to read of an exchange. */
const NOTHING = {
  awaited: "Nothing yet. What a request carries is kept once it is over.",
  dropped: "Its session has nothing of it left. The latest exchanges push the oldest out, and this one may have gone with them.",
  nothing: "Its session kept nothing of it.",
  forgotten: "Its session no longer has this request in its log.",
};
/** Leads to the setting that has the sessions `of` a project, and of the app they run, keep their
 * traffic. */
const goCapture = ({ app, project: path }) => {
  const scope = app ? { kind: overview.apps.includes(app) ? "app" : "here", name: app } : { kind: "project" };
  return goAbout({ scope, section: "network", field: "network.capture" }, path);
};

/** What the request of `row` carried, as the session `about` kept it. `of` is the project and the
 * app it ran. */
async function showTraffic(row, about, of) {
  const id = freshId();
  const { button, fill, close, open } = laterDialog(id, [h("h2", { id }, "What this request carried"), h("p", { class: "mono" }, row.subject)]);
  const read = async () => {
    let said;
    try {
      said = await call("traffic", { ...about, seq: row.opens });
    } catch (e) {
      fill(unread(e.message), h("div", { class: "row" }, close()));
      return false;
    }
    const { level, kept, parts } = said;
    const more = kept === "awaited" || parts.some(({ part }) => part.startsWith("ws-")) || row.subject.includes(" WS ");
    fill(
      NOTHING[kept] && h("p", {}, NOTHING[kept]),
      parts.map(({ part, text, bytes, cut, short }) => {
        const label = PARTS[part] ?? part;
        if (part === "injected") return h("p", {}, `${label}, without the value: `, text.split("\n").map((name, i) => [i > 0 && ", ", h("code", {}, name)]));
        return h("section", {},
          h("h3", {}, label),
          h("div", { class: "diff journal printed carried", role: "group", "aria-label": label, tabindex: 0 }, text),
          short ? h("p", { class: "hint" }, "The rest is read with ", h("code", {}, "sbx net logs --with-body"), ".")
            : cut && h("p", { class: "hint" }, `Only the first ${size(bytes)} were kept.`));
      }),
      level === "headers" && parts.length > 0 && h("p", { class: "help" }, "Its session keeps the headers alone. A setting has the later ones keep the contents too."),
      parts.length > 0 && h("p", { class: "help" }, "The secrets sbx knows are masked. Anything else shows as it crossed, a password or a cookie included."),
      h("div", { class: "row" }, close(), level === "headers" && parts.length > 0 && button("Go to the setting", () => goCapture(of)), more && button("Read again", read)),
    );
    return false;
  };
  fill(h("p", { class: "help" }, "Asking its session…"), h("div", { class: "row" }, close()));
  open();
  await read();
}

/** What became of what a line of the activity tells of, by its word. */
const ENDINGS = { deny: "was refused", blocked: "was stopped", error: "failed" };

/** What a line of the activity is about, in a word: the file of a program, or an address and its port. */
const named = ({ kind, host, port, path }) => (kind === "program" ? path : host ? `${host.includes(":") ? `[${host}]` : host}:${port}` : "A connection");
/** A reason as a sentence. */
const sentence = (why) => coded(`${why[0].toUpperCase()}${why.slice(1).replace(/\.$/, "")}.`);

/** What decides of the thing `row` of the activity tells of, and the rule that has it decided the
 * other way: in its session `about`, while it runs, and in the launches to come. `of` is the project
 * and the app it ran. `asks` is the call that finds the rule, `title` makes the heading out of what
 * the line is about, and `says` tells its answer in paragraphs. A program that is denied is so by its
 * name, or by its file alone where the answer holds a rule for that as well. */
async function showDecided(row, about, of, { asks, allow, title, says }) {
  const { kind, method, path } = row.about;
  const program = kind === "program";
  const to = named(row.about);
  const id = freshId();
  const { body, button, fill, close, open } = laterDialog(id, [
    h("h2", { id }, title(to)),
    !program && method && h("p", { class: "mono" }, `${method === "WS" ? "WebSocket" : method} ${path ?? ""}`),
  ]);
  fill(h("p", { class: "help" }, "Looking at the rules…"), h("div", { class: "row" }, close()));
  open();

  let said;
  try {
    said = await call(asks, { ...row.about, project: of.project, app: of.app ?? null });
  } catch (e) {
    fill(unread(e.message), h("div", { class: "row" }, close()));
    return;
  }
  const running = sessionOf(about.pid, about.start);
  const names = program && !allow && said.session;
  const serves = ({ rule, session }) => (session && running) || rule?.text !== undefined;
  const either = names && said.file && [said, said.file].some(serves);
  const draw = (alone) => {
    const { rule, session } = alone ? said.file : said;
    const whom = names && !alone ? `any ${names}` : to;
    const here = session && running;
    const give = async () => {
      $(".notice", body)?.remove();
      try {
        const { note } = await call("give", { ...about, about: program ? "programs" : "network", verdict: allow ? "allow" : "deny", rule: session });
        toast(note ?? `This session ${allow ? "allows" : "denies"} ${whom} from now on.`, Boolean(note));
      } catch (e) {
        $(".row", body).before(unread(e.message));
        return false;
      }
    };
    fill(
      either && segments("What the rule covers", [[false, `Any ${names}`], [true, "This file"]], alone, (id) => {
        draw(id);
        $('.segments [aria-pressed="true"]', body).focus();
      }),
      says({ ...said, rule, session, running, program, alone }),
      rule?.text !== undefined && ruleShown(rule),
      here && (rule?.text === undefined || session !== rule.rule) && h("p", { class: "help" }, "The rule its session would be given is ", h("code", {}, session), "."),
      h("div", { class: "row" }, close(),
        here && button(allow ? "Allow in this session" : "Deny in this session", give),
        rule?.at && button(goLabel(rule.at), () => goAbout(rule.at, of.project), true),
        rule?.text !== undefined && button("Save the rule", () => saveRule(rule, { to: whom, allow }), true)),
    );
  };
  draw(false);
}

/** Why `row` was refused, and what lets the same thing through. */
const showRefused = (row, about, of) => {
  const lets = (rule) => {
    if (!rule) {
      return { blocked: "A guard of sbx stopped it, whatever the rules allow. No rule lets it through.", error: "The rules let it through: it failed on its way." }[row.token] ?? "No rule of the network settings changes that.";
    }
    if (rule.already) return "The settings let it through as they are. Its session was started with others, or was given a rule of its own.";
    if (rule.why) return coded(`No rule is offered: ${rule.why}.`);
    return `This rule has the later launches of ${of.name} let it through.`;
  };
  return showDecided(row, about, of, {
    asks: "refused", allow: true,
    title: (to) => `${to} ${ENDINGS[row.token] ?? "was refused"}`,
    says: ({ why, rule }) => [
      h("p", {}, sentence(why)),
      h("p", {}, lets(rule)),
    ],
  });
};

/** What denies from now on what `row` tells was let through. */
const showAllowed = (row, about, of) => {
  const later = (rule) => {
    if (rule.already) return "The settings deny it as they are. Its session was started with others, or was given a rule of its own.";
    if (rule.why) return coded(`No rule is offered for later launches: ${rule.why}.`);
    return `The rule below has the later launches of ${of.name} deny it.`;
  };
  return showDecided(row, about, of, {
    asks: "block", allow: false,
    title: (to) => `Deny ${to}?`,
    says: ({ rule, session, running, program, alone }) => [
      h("p", {}, alone ? "The rule names this file alone: the same program in another folder still starts. A program is looked for in one folder after the other, with a line for each: where it was not found, this rule closes nothing."
        : program ? session && ["The rule names every program called ", h("code", {}, session), ", wherever its file is. A copy under another name still starts."]
        : "A rule for it covers the whole address on this port, whatever the method or the path."),
      session && running && h("p", {}, `Its session denies the next ${program ? "start" : "request"}, and what is already ${program ? "running" : "open"} goes on. The rule can be taken back on the Sessions page.`),
      h("p", {}, later(rule)),
    ],
  });
};

/** What the lines shown in `log` say was refused: each different thing once, with how many times it
 * was, the most refused first. */
const refusalsIn = (log) => {
  const each = new Map();
  for (const { hidden, refusal } of log.children) {
    if (hidden || !refusal) continue;
    const key = JSON.stringify(refusal);
    each.set(key, { about: refusal, times: (each.get(key)?.times ?? 0) + 1 });
  }
  return [...each.values()].sort((a, b) => b.times - a.times);
};

/** Each address and program of `refusals`, for the person to tick those to let through: in the session
 * `about`, while it runs, and in the launches to come. `of` is the project and the app it ran, and
 * `partial` says that lines are missing from those the refusals were read in. */
async function sortRefusals(refusals, about, of, partial) {
  const id = freshId();
  const { body, button, fill, close, open } = laterDialog(id, [h("h2", { id }, "What was refused")]);
  const ends = (...buttons) => h("div", { class: "row" }, close(), buttons);
  const asks = (what, lines) => call(what, { project: of.project, app: of.app ?? null, of: lines.map((at) => refusals[at].about) });
  fill(h("p", { class: "help" }, "Looking at the rules…"), ends());
  open();

  let said;
  try {
    said = await asks("sort", [...refusals.keys()]);
  } catch (e) {
    fill(unread(e.message), ends());
    return;
  }
  const { items, none, left } = said;
  const running = sessionOf(about.pid, about.start);
  for (const item of items) {
    const first = refusals[item.of[0]].about;
    item.to = named(first);
    item.about = first.kind === "program" ? "programs" : "network";
    item.times = item.of.reduce((sum, at) => sum + refusals[at].times, 0);
    item.saves = Boolean(item.rule?.rule) && !item.rule.already;
    item.gives = Boolean(item.session && running);
  }
  items.sort((a, b) => b.times - a.times);
  const able = items.filter((item) => item.saves || item.gives);
  const shut = items.filter((item) => !able.includes(item));
  const chosen = new Set();
  const these = (some) => (some.length === 1 ? some[0].to : `these ${some.length}`);
  const told = (item) => {
    const { why, rule } = item;
    return [
      `Refused ${count(item.times, "time")}. `, why.map((why) => [sentence(why), " "]),
      rule?.already && "The settings let it through as they are.",
      rule?.why && ["No rule is offered for later launches: ", coded(rule.why), "."],
    ];
  };

  const list = () => {
    const buttons = [];
    const picks = (key) => [...chosen].filter((item) => item[key]);
    const tell = () => { for (const { el, key } of buttons) el.disabled = !picks(key).length; };
    const act = (label, key, does, main) => {
      const el = button(label, does, main);
      buttons.push({ el, key });
      return el;
    };
    const status = h("div", { role: "status" });
    const give = async () => {
      const given = [];
      const failed = [];
      for (const item of picks("gives")) {
        try {
          const { note } = await call("give", { ...about, about: item.about, verdict: "allow", rule: item.session });
          given.push(item);
          if (note) failed.push(`${item.to}: ${note}`);
        } catch (e) {
          failed.push(`${item.to}: ${e.message}`);
        }
      }
      status.replaceChildren(...[given.length > 0 && h("p", {}, `This session allows ${these(given)} from now on.`), ...failed.map(unread)].filter(Boolean));
      return false;
    };
    const line = (item) => h("li", {}, h("label", {},
      h("input", { type: "checkbox", checked: chosen.has(item), onchange: (e) => { chosen[e.target.checked ? "add" : "delete"](item); status.replaceChildren(); tell(); } }),
      h("span", {}, h("code", {}, item.rule?.rule ?? item.session ?? item.to), h("small", {}, told(item)))));
    const at = items.find(({ rule }) => rule?.at)?.rule.at ?? none?.at;
    fill(
      able.length > 0 && h("p", {}, "Tick what to let through. What you leave stays refused."),
      none && h("div", { class: "notice" }, h("p", {}, coded(`No rule can be saved for later launches: ${none.why}.`))),
      able.length > 0 && h("ul", { class: "ticks" }, able.map(line)),
      shut.length > 0 && h("details", { class: "more", open: !able.length },
        h("summary", {}, `${count(shut.length, able.length ? "other" : "refusal")} no rule is offered for`),
        h("ul", { class: "tried" }, shut.map((item) => h("li", {}, h("code", {}, item.to), h("span", {}, told(item)))))),
      left > 0 && h("p", { class: "help" }, `${left} more are not listed. Search the lines to sort fewer at once.`),
      partial && h("p", { class: "help" }, "Lines are missing from the page, so more may have been refused."),
      status,
      ends(
        at && button(goLabel(at), () => goAbout(at, of.project)),
        able.some((item) => item.gives) && act("Allow in this session", "gives", give),
        able.some((item) => item.saves) && act("See the change", "saves", () => change(picks("saves")), true)),
    );
    tell();
  };

  const change = async (picked) => {
    let rule;
    try {
      rule = await asks("lay", picked.flatMap((item) => item.of));
    } catch (e) {
      rule = { why: e.message.replace(/\.$/, "") };
    }
    const back = button("Back", () => { list(); return false; });
    fill(
      h("p", {}, rule.already ? "The settings let them through as they are by now."
        : rule.why ? coded(`No rule can be saved: ${rule.why}.`)
          : `${picked.length === 1 ? "This rule has" : "These rules have"} the later launches of ${of.name} let ${these(picked)} through.`),
      rule.text !== undefined && ruleShown(rule),
      ends(back, rule.text !== undefined && button("Save", () => saveRule(rule, { to: these(picked), allow: true }), true)),
    );
    return false;
  };
  list();
}

/** A row of buttons of which one is pressed: the one of `options`, each an id and its label, that has
 * the id `picked`, then the last one clicked, whose id `pick` is given. */
function segments(label, options, picked, pick) {
  const group = h("div", { class: "segments", role: "group", "aria-label": label }, options.map(([id, text]) =>
    h("button", { type: "button", "aria-pressed": String(id === picked), onclick: (e) => {
      for (const button of group.children) button.setAttribute("aria-pressed", String(button === e.currentTarget));
      pick(id);
    } }, text)));
  return group;
}

/** That nothing waits for the answer to `request` any more, or for how many of its copies. */
const gaveUp = ({ count, gave_up: left }) => left > 0 && (left < count ? `, ${left} gave up` : ", gave up");

/** What waits for an answer, as a card to give it on. */
function parkedCard(first) {
  let parked = first;
  let hold = "once";
  const { rules } = first.program ?? {};
  const widths = [rules?.path && ["path", "This file"], rules?.name && ["name", `Any ${rules.name}`]].filter(Boolean);
  let width = widths[0]?.[0];
  const holds = [["once", "Once"], ...(!first.program || width ? [["hour", "One hour"], ["session", "This session"], ["always", "Always"]] : [])];
  const meaning = () => {
    if (hold === "once") {
      if (!parked.program) return `Answers ${parked.requests.length === 1 ? "this request" : `these ${parked.requests.length} requests`} alone. The next one asks again.${parked.requests.some(gaveUp) ? " One that gave up is not sent: a longer answer decides the next." : ""}`;
      return width ? "Answers this start alone. The next one asks again." : "No rule names it alone, so it can only be answered this once.";
    }
    const until = {
      hour: `for an hour, then asks again.${first.program ? "" : " What was let through by then is not cut."}`,
      session: "until the session ends.",
      always: "until the session ends, then shows you the rule to save for later launches.",
    }[hold];
    if (!parked.program) return `Answers every request to ${parked.to} the same way, whatever its method or path, ${until} A WebSocket still needs a rule of its own.`;
    return width === "path" ? `Answers every start of ${rules.path} the same way ${until}` : `Answers every program named ${rules.name} the same way, wherever its file is, ${until}`;
  };
  const asked = h("ul", { class: "asked" });
  const means = h("p", { class: "hint" });
  const choice = (label, options, picked, pick) => segments(label, options, picked, (id) => {
    pick(id);
    which.hidden = hold === "once";
    means.textContent = visible(meaning());
  });
  const which = h("div", { class: "which", hidden: true }, widths.length > 1 && choice("What the answer is for", widths, width, (id) => { width = id; }));
  const session = sessionOf(first.session);
  const answer = (allow) => decide([parked], allow, hold, el.querySelectorAll(".row button"), width);
  const el = h("section", { class: "parked", "aria-label": first.to },
    h("h2", { class: "mono" }, first.to),
    h("p", { class: "where" }, first.program ? "A program wants to start in " : "Asked by ", h("b", {}, nameOf(first.session)), session && [", ", h("span", { class: "mono" }, session.project)]),
    asked,
    h("div", { class: "answers" },
      choice("How long the answer holds", holds, hold, (id) => { hold = id; }),
      h("div", { class: "row" },
        h("button", { class: "button", type: "button", onclick: () => answer(false) }, "Deny"),
        h("button", { class: "button primary", type: "button", onclick: () => answer(true) }, "Allow"))),
    which, means);
  return {
    el,
    update(next) {
      const grew = idsOf(next).some((id) => !idsOf(parked).includes(id));
      parked = next;
      asked.replaceChildren(...(next.program
        ? [h("li", {}, h("code", {}, next.program.path), h("span", {}, `refused in ${next.program.left} s without an answer`))]
        : next.requests.map((request) => h("li", {},
            h("code", {}, request.method && `${request.method} `, request.path),
            h("span", {}, request.count > 1 && `${request.count} times, `, `waiting ${span(request.waiting)}`, gaveUp(request))))));
      means.textContent = visible(meaning());
      return grew;
    },
  };
}

function aboveRequests(now) {
  if (!now.size) {
    const at = (section) => linkTo({ kind: "project" }, section);
    return h("div", { class: "notice" }, h("p", {}, live.unread.length ? "Nothing is waiting in the sessions that answered." : "Nothing is waiting."),
      h("p", { class: "help" }, "A sandbox asks here once its ", h("a", { href: at("network") }, "network"), " or its ", h("a", { href: at("programs") }, "programs"), " are set to ask you."));
  }
  if (now.size === 1) return null;
  const all = (label, allow) => h("button", { class: "button", type: "button", onclick: (e) => decide([...parkedCards().values()], allow, "once", e.target.parentElement.children) }, label);
  return h("div", { class: "row" }, all(`Deny all ${now.size}`, false), all(`Allow all ${now.size}, this once`, true));
}

/** The terminal of this console that `session` runs in. */
const terminalOf = (session) => live?.terminals.find(({ pid, start }) => pid === session.pid && start === session.start);

/** Open a shell in a running session, in a terminal of this page. */
async function openShell(about) {
  const { terminal } = await call("attach", { ...about, terminal: SIZE });
  location.hash = `#/terminal/${terminal}`;
  listen();
}

function drawSessions() {
  drawn.clear();
  return [
    h("div", { class: "titled" }, h("h1", {}, "Sessions"), h("a", { class: "button", href: "#/start" }, "Start a session")),
    h("p", { class: "lead" }, "The sandboxes running on this machine, of every project."),
    h("div", { class: "two" }, h("div", { class: "live", "data-of": "sessions" }), drawFinished()),
  ];
}

/** Have the list of the sessions that ended read again. */
let readFinished = () => {};

/** The sessions of the project that ended and left something to read. */
function drawFinished() {
  const box = h("section", { "aria-label": "Finished sessions" });
  const row = ({ pid, start, name, age, did, printed }) => h("div", { class: "ended" },
    h("b", {}, name), h("span", { class: "about" }, `process ${pid}, ${ago(age)}`),
    h("span", { class: "reads" },
      did && h("a", { href: `#/activity/${pid}/${enc(start)}` }, "What it did"),
      printed && h("a", { href: `#/activity/${pid}/${enc(start)}/output` }, "What it printed")));
  const read = async () => {
    let list;
    try {
      const { sessions } = await call("finished", { project });
      list = sessions.length
        ? [h("p", { class: "help" }, "The ones of this project, with when each last did or printed something."), ...firstOf(sessions.map(row), "session")]
        : [h("p", { class: "help" }, "None of this project left anything to read. What a session prints is kept when it runs in the background, and what it does when ", h("a", { href: RECORDS }, "the setting for it"), " is on.")];
    } catch (error) {
      list = [unread(error.message)];
    }
    box.replaceChildren(h("h2", { class: "section-title" }, "Finished"), ...list.filter(Boolean));
  };
  readFinished = read;
  read();
  return box;
}
/** Where the setting that has sessions keep a record is. */
const RECORDS = `${linkTo({ kind: "project" }, "alerts")}/observe.record`;

function aboveSessions(now) {
  const { what, state } = live.starting ?? {};
  return [
    state === "starting" && h("div", { class: "notice" }, h("p", {}, "Starting ", h("code", {}, what), ". It shows here once it runs."), h("a", { class: "button", href: "#/start" }, "See how it goes")),
    state === "failed" && h("div", { class: "notice bad" }, h("p", {}, h("code", {}, what), " did not start."), h("a", { class: "button", href: "#/start" }, "See why")),
    // The terminals no session below is in: a shell in one of them, one that is being set up or is over.
    ...live.terminals.filter((one) => !live.sessions.some((session) => terminalOf(session) === one)).map(({ id, what: of, over, project: at }) =>
      h("div", { class: "notice" }, h("p", {}, h("code", {}, of), ` in ${at.split("/").pop() || "/"} ${over ? "has ended." : "is in a terminal of this page."}`), h("a", { class: "button", href: `#/terminal/${id}` }, over ? "See what it left" : "Go to it"))),
    !now.size && !live.terminals.length && state !== "starting" && h("div", { class: "notice" }, h("p", {}, "No sandbox is running."), h("p", { class: "help" }, "Start one here, or with ", h("code", {}, "sbx run"), " in the folder of a project.")),
  ];
}

const VERDICTS = { allow: "Allows", deny: "Refuses", mute: "Leaves out of the log" };
/** What a rule given to a running session decides of, what it can do there, and how one reads. */
const GIVEN = {
  network: { label: "An address", verdicts: { allow: "Allow", deny: "Refuse", mute: "Leave out of the log" }, placeholder: "api.example.com" },
  programs: { label: "A program", verdicts: { allow: "Allow", deny: "Refuse" }, placeholder: "git" },
};
/** How long a session holds a rule it is given, in seconds. */
const HELD = [["", "Until the session ends"], ["600", "For 10 minutes"], ["3600", "For an hour"], ["28800", "For 8 hours"]];
/** A form that gives the session `about` a rule of what it `takes`, then has it read again. */
function drawGive(about, takes, silent, then) {
  const kinds = Object.keys(GIVEN).filter((kind) => takes[kind]);
  // One that did not answer is not known to have nothing that takes a rule.
  if (!kinds.length) return silent ? null : h("p", { class: "help" }, "It filters neither its network nor its programs, so there is no rule to give it.");
  const rule = { about: kinds[0], verdict: "allow", rule: "", seconds: "" };
  const failed = h("div", { role: "status" });
  const form = h("form", { class: "row", onsubmit: async (e) => {
    e.preventDefault();
    const go = $(".button", form);
    go.disabled = true;
    failed.replaceChildren();
    let given;
    try {
      given = await call("give", { ...about, ...rule, seconds: Number(rule.seconds) || null });
    } catch (error) {
      go.disabled = false;
      return failed.replaceChildren(unread(error.message));
    }
    // The card asks again by itself, and says when it is given no answer.
    await readAgain(then);
    rule.rule = "";
    draw();
    $("input", form).focus();
    const time = HELD.find(([seconds]) => seconds && seconds === rule.seconds)?.[1].toLowerCase() ?? "from now on";
    toast(given.note ?? `It decides ${time}`, Boolean(given.note));
  } });
  const pick = (name, label, choices) => h("select", { "aria-label": label, onchange: (e) => { rule[name] = e.target.value; draw(); $(`[aria-label="${label}"]`, form).focus(); } },
    choices.map(([value, says]) => h("option", { value, selected: value === rule[name] }, says)));
  const draw = () => {
    const { verdicts, placeholder } = GIVEN[rule.about];
    if (!verdicts[rule.verdict]) rule.verdict = "allow";
    // What is left out of the log is until the session ends.
    if (rule.verdict === "mute") rule.seconds = "";
    form.replaceChildren(
      pick("verdict", "What the rule does", Object.entries(verdicts)),
      pick("about", "What it is about", kinds.map((kind) => [kind, GIVEN[kind].label])),
      h("input", { class: "mono", "aria-label": "Rule", autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder, value: rule.rule, oninput: (e) => { rule.rule = e.target.value; } }),
      rule.verdict !== "mute" && pick("seconds", "How long it decides", HELD),
      h("button", { class: "button" }, "Give it this rule"));
  };
  draw();
  return h("div", {}, form, h("p", { class: "hint" }, "It goes when the session ends, when its time is over, or when you take it back. What it let through by then is not cut."), failed);
}
/** The rules the session `about` was given while it runs, each with the button that has it let go
 * of it. `then` reads the session again, and `last` puts the keyboard where it goes from the last
 * one. */
function givenRules(about, then, last) {
  const list = h("ul", { class: "given" });
  const note = h("p", { class: "help" });
  /** A row for each, which stays while its rule does: only the time it has left changes. */
  const rows = new Map();
  const keyOfRule = ({ about: on, verdict, rule }) => JSON.stringify([on, verdict, rule]);
  const takeBack = async (e, given) => {
    const button = e.target;
    button.disabled = true;
    let taken;
    try {
      taken = await call("forget", { ...about, about: given.about, verdict: given.verdict, rule: given.rule });
    } catch (error) {
      button.disabled = false;
      return inform("It was not taken back", [error.message]);
    }
    // The button that was pressed goes with its rule: the next one takes its place.
    const row = rows.get(keyOfRule(given));
    const at = [...list.children].indexOf(row?.el);
    row?.el.remove();
    rows.delete(keyOfRule(given));
    const next = list.children[at] ?? list.lastElementChild;
    next ? $("button", next).focus() : last();
    await readAgain(then);
    toast(taken.note ?? "It decides nothing any more", Boolean(taken.note));
  };
  const drawRow = (given) => {
    const time = h("span", {});
    return { time, el: h("li", {},
      h("span", {}, `${VERDICTS[given.verdict]}${given.about === "programs" ? " the program" : ""}`),
      h("code", {}, given.rule),
      time,
      h("button", { class: "quiet", type: "button", "aria-label": `Take back ${given.rule}`, onclick: (e) => takeBack(e, given) }, "Take it back")) };
  };
  return {
    els: [list, note],
    update(held, silent) {
      const now = new Set(held.map(keyOfRule));
      for (const [key, { el }] of rows) if (!now.has(key)) { el.remove(); rows.delete(key); }
      held.forEach((given, i) => {
        const key = keyOfRule(given);
        if (!rows.has(key)) rows.set(key, drawRow(given));
        const { el, time } = rows.get(key);
        if (list.children[i] !== el) list.insertBefore(el, list.children[i] ?? null);
        say(time, given.left ? `${span(given.left)} left` : "");
        time.hidden = !given.left;
      });
      list.hidden = !held.length;
      say(note, silent ? `The session did not say all of them (${silent}).` : held.length ? "" : "None. An answer given for the session shows here.");
      note.hidden = !note.textContent;
    },
  };
}

/** What a session runs: the programs of its command, then on request what sbx runs around them. Part
 * of what tells the two apart is chosen by the processes themselves, so what is set aside is counted. */
function processList() {
  const tree = () => h("pre", { class: "toml diff tree" });
  const fill = (into, rows) => into.replaceChildren(...rows.map(({ at, pid, command, own }) => h("div", { class: own ? "own" : null }, `${"  ".repeat(at)}${pid}  ${command}`)));
  const [mine, all] = [tree(), tree()];
  const none = h("p", { class: "help" }, "Nothing of its own runs in it now.");
  const told = h("summary", {});
  const around = h("details", { class: "more" }, told, all);
  const more = h("p", { class: "hint" });
  let drawn;
  return {
    els: [mine, none, around, more],
    update(detail) {
      const { processes } = detail;
      const now = JSON.stringify([processes, detail.more]);
      if (now === drawn) return;
      drawn = now;
      // A program starts a tree of its own where the process above it is of sbx.
      let from = 0;
      const programs = [];
      for (const process of processes) {
        if (process.own) { from = process.depth + 1; continue; }
        from = Math.min(from, process.depth);
        programs.push({ ...process, at: process.depth - from });
      }
      const others = processes.length - programs.length;
      fill(mine, programs);
      mine.hidden = !programs.length;
      none.hidden = programs.length > 0;
      told.textContent = `With the ${count(others, "process", "processes")} of sbx around ${programs.length === 1 ? "it" : "them"}`;
      fill(all, processes.map((process) => ({ ...process, at: process.depth })));
      around.hidden = !others;
      more.textContent = `${count(detail.more, "more process", "more processes")} not listed.`;
      more.hidden = !detail.more;
    },
  };
}

/** What each part was last drawn from. */
const drawnFrom = new WeakMap();
/** Fill `into` with what `draw` gives when what it stands on moved, and leave it as the person has it
 * otherwise. */
function redraw(into, key, draw) {
  const now = JSON.stringify(key);
  if (drawnFrom.get(into) === now) return;
  drawnFrom.set(into, now);
  into.replaceChildren(...[draw()].flat().filter(Boolean));
}

/** What a session is connected to now, whose activity is read at `activity`. */
function openConnections(activity) {
  const list = h("ul", { class: "given flows" });
  const note = h("p", { class: "help" });
  /** A row for each, whose words alone change while it stays open. */
  const rows = [];
  return {
    els: [list, note],
    update({ open, unlisted, takes }, silent) {
      const now = open ?? [];
      now.forEach(({ host, port, proto, seconds, up, down }, i) => {
        if (!rows[i]) {
          const [to, how] = [h("code", {}), h("span", {})];
          rows[i] = { to, how, el: h("li", {}, to, how) };
          list.append(rows[i].el);
        }
        say(rows[i].to, `${host}:${port}`);
        say(rows[i].how, `${proto.toUpperCase()}, for ${span(seconds)}: ${size(up)} sent, ${size(down)} received`);
      });
      for (const { el } of rows.splice(now.length)) el.remove();
      list.hidden = !now.length;
      redraw(note, [unlisted, now.length > 0, Boolean(open), takes.network, silent], () =>
        unlisted > 0 ? `${unlisted} more not listed.`
          : now.length ? null
          : open ? ["None. A short request is over before it shows here: ", h("a", { href: activity }, "its activity"), " lists them."]
          : silent || takes.network ? `The session did not say them${silent && ` (${silent})`}.`
          : "sbx does not filter its network, so it does not see its connections.");
      note.hidden = !note.childNodes.length;
    },
  };
}

function sessionCard(session) {
  const about = { pid: session.pid, start: session.start };
  const age = h("span", { class: "about" });
  const asks = h("a", { href: "#/requests", hidden: true });
  const activity = `#/activity/${session.pid}/${enc(session.start)}`;
  const reading = h("div", {}, h("p", { class: "help" }, "Reading what it runs…"));
  const [runs, open] = [processList(), openConnections(activity)];
  const give = h("div", {});
  const again = async () => take(await call("inside", about));
  const rules = givenRules(about, again, () => $("input", give)?.focus());
  const found = h("div", { hidden: true },
    h("h3", {}, "What it runs"), runs.els,
    h("h3", {}, "Connections open now"), open.els,
    h("h3", {}, "Rules given while it runs"), rules.els, give);
  const take = (detail) => {
    const silent = [...new Set(detail.unread)].join(", ");
    reading.replaceChildren();
    found.hidden = false;
    runs.update(detail);
    open.update(detail, silent);
    rules.update(detail.rules, silent);
    // One that stops answering for a while still takes what it took.
    if (!silent || !drawnFrom.has(give)) redraw(give, detail.takes, () => drawGive(about, detail.takes, silent, again));
  };
  let turn = 0;
  const follow = () => {
    const mine = ++turn;
    const over = () => mine !== turn || !el.open;
    keepAsking("inside", found, () => about, (detail) => over() || take(detail), (why) => { if (!over()) reading.replaceChildren(unread(why)); });
  };
  const stop = async (e) => {
    const button = e.target;
    if (!(await ask(`Stop ${session.name}?`, "It is asked to end, and killed if it is still there after 10 seconds.", "Stop it"))) return;
    button.disabled = true;
    try {
      const { ended } = await call("stop", about);
      toast({ stopped: `Stopped ${session.name}`, killed: `${session.name} did not end by itself, and was killed`, gone: `${session.name} had already ended` }[ended]);
    } catch (error) {
      inform("It was not stopped", [error.message]);
    }
    button.disabled = false;
    await listen();
  };
  const its = h("a", { class: "button", hidden: true }, "Go to its terminal");
  const shell = async (e) => {
    const button = e.target;
    button.disabled = true;
    try {
      await openShell(about);
    } catch (error) {
      button.disabled = false;
      inform("No shell was opened", [error.message]);
    }
  };
  const el = h("details", { class: "entry", ontoggle: (e) => { if (e.target === el && el.open) follow(); } },
    h("summary", {}, h("b", {}, session.name), asks, age),
    h("div", { class: "inside" },
      h("dl", { class: "facts" },
        h("dt", {}, "Project"), h("dd", { class: "mono" }, session.project),
        h("dt", {}, "Runs"), h("dd", {}, session.app ? `The app ${session.app}` : session.kind === "shell" ? "A shell" : "A command", session.detached ? ", in the background" : ", in a terminal"),
        h("dt", {}, "Process"), h("dd", { class: "mono" }, session.pid)),
      reading, found,
      h("div", { class: "row end" },
        h("a", { class: "button", href: activity }, "Follow what it does"),
        session.detached && h("a", { class: "button", href: `${activity}/output` }, "Read what it prints"),
        session.tasks && h("a", { class: "button", href: `${activity}/tasks` }, "Run its tasks"),
        its, h("button", { class: "button", type: "button", onclick: shell }, "Open a shell in it"),
        h("button", { class: "button danger", type: "button", onclick: stop }, "Stop it"))));
  return {
    el,
    update(next) {
      const waiting = [...parkedCards().values()].filter((of) => of.session === next.pid).length;
      asks.hidden = !waiting;
      asks.textContent = `${waiting} waiting`;
      age.textContent = next.age === null ? "" : `for ${span(next.age)}`;
      const terminal = terminalOf(next);
      its.hidden = !terminal;
      if (terminal) its.href = `#/terminal/${terminal.id}`;
      return false;
    },
  };
}

// ---------------------------------------------------------------- what a session does, and prints

/** What each feed of a session is about, by the name it is given in the lines of `sbx logs`. */
const FEEDS = { proc: "Programs", net: "Network", fs: "Files", ssh: "SSH keys", broker: "Brokers", signer: "Signatures", task: "Tasks" };
/** The most lines kept on screen: past them, the oldest leave. */
const LINES_MAX = 2000;
/** The most characters drawn of one line of what a program printed: past them, they are counted. */
const LINE_MAX = 4000;

/** Words sbx wrote for a terminal, with what it puts between backticks as code. */
const coded = (text) => text.split("`").map((part, i) => (i % 2 ? h("code", {}, part) : part));

/** The top of the pages about one session, which name each other when there are several. `lead` says
 * what is read there while the session runs, and `past` once it has ended. */
function sessionHead(here, lead, past) {
  const { pid, start } = route;
  const title = h("h1", {}, nameOf(pid, start));
  const about = h("span", {}, lead);
  const view = (path, label) => h("a", { href: `#/activity/${pid}/${enc(start)}${path}`, "aria-current": here === label ? "page" : null }, label);
  const [output, tasks] = [view("/output", "Output"), view("/tasks", "Tasks")];
  const views = h("div", { class: "segments", role: "group", "aria-label": "What to read of it" }, view("", "Activity"), view("/files", "Files written"), output, tasks);
  const update = (was) => {
    const session = sessionOf(pid, start);
    if (session ?? was) title.textContent = visible((session ?? was).name);
    if (was) about.textContent = past;
    // What a session prints is read here only when it has no terminal of its own.
    output.hidden = here !== "Output" && !(session?.detached || was?.printed);
    tasks.hidden = here !== "Tasks" && !session?.tasks;
  };
  update();
  return { update, el: [h("div", { class: "titled" }, title, views), h("p", { class: "lead" }, about, " ", h("a", { href: "#/sessions" }, "All sessions"))] };
}

/** A column of lines, of which `fits` chooses the ones shown. The last one is kept in view until a
 * person scrolls up from it; what comes then is counted on a button that goes back down. Tab stops
 * at one button of the lines, and the arrows go from it to the others: a button put in a line is
 * given a `tabindex` of -1. */
function lineBox(label, fits, empty) {
  let end = 0;
  let unseen = 0;
  let earlier = 0;
  let words = "";
  const log = h("div", { class: "diff journal", role: "log", "aria-live": "off", "aria-label": label, tabindex: 0, onscroll: () => { if (!away()) seen(); } });
  const latest = h("button", { class: "button latest", type: "button", hidden: true, onclick: () => toEnd() });
  const away = () => log.scrollTop < end - 4 && log.scrollHeight - log.scrollTop - log.clientHeight > 4;
  const seen = () => { unseen = 0; latest.hidden = true; };
  const toEnd = () => {
    log.scrollTop = log.scrollHeight;
    end = log.scrollTop;
    seen();
  };
  new ResizeObserver(() => away() || toEnd()).observe(log);
  const [up, down] = ["previousElementSibling", "nextElementSibling"];
  /** `line`, or the first one the way `step` goes from it, that shows and has a button. */
  const acted = (line, step) => {
    while (line && (line.hidden || !$("button", line))) line = line[step];
    return line;
  };
  /** The button Tab stops at, and whether the keyboard has been on it. */
  let stop;
  let used = false;
  const stopAt = (button) => {
    if (stop) stop.tabIndex = -1;
    stop = button;
    if (stop) stop.tabIndex = 0;
  };
  /** Stop at the last line, unless the keyboard was left on one that still shows. */
  const restop = () => {
    if (used && stop.isConnected && !stop.closest(".journal > div").hidden) return;
    used = false;
    const last = acted(log.lastElementChild, up);
    stopAt(last && $("button", last));
  };
  log.addEventListener("focusin", (e) => {
    if (e.target === log) return;
    stopAt(e.target);
    used = true;
  });
  log.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.altKey || e.metaKey || e.shiftKey) return;
    if (e.target === log) {
      if (e.key !== "Tab") return;
      // The arrows scroll the lines from here: Tab goes on with the one they were left at.
      const from = box.looked([...log.children].filter((line) => !line.hidden));
      const line = acted(from, down) ?? acted(from, up);
      if (line) stopAt($("button", line));
      return;
    }
    const line = e.target.closest(".journal > div");
    const at = [...line.querySelectorAll("button")].indexOf(e.target);
    const [to, nth] = {
      ArrowLeft: [line, at - 1],
      ArrowRight: [line, at + 1],
      ArrowUp: [acted(line[up], up), at],
      ArrowDown: [acted(line[down], down), at],
      Home: [acted(log.firstElementChild, down), at],
      End: [acted(log.lastElementChild, up), at],
    }[e.key] ?? [];
    if (!to) return;
    const buttons = to.querySelectorAll("button");
    buttons[Math.max(0, Math.min(nth, buttons.length - 1))].focus();
    e.preventDefault();
  });
  /** How far down the lines `line` begins. */
  const topOf = (line) => line.getBoundingClientRect().top - log.getBoundingClientRect().top + log.scrollTop;
  const show = (line) => {
    line.hidden = !fits(line) || !(line.says ?? line.textContent).toLowerCase().includes(words);
    return !line.hidden;
  };
  const box = {
    log,
    /** What is said where there is no line. */
    empty,
    el: h("div", { class: "lines" }, log, latest),
    find: h("input", { type: "search", placeholder: "Find in these lines", "aria-label": "Find in these lines", oninput: (e) => { words = e.target.value.trim().toLowerCase(); box.filter(); } }),
    /** Choose the lines shown again. */
    filter() {
      for (const line of log.children) show(line);
      restop();
      toEnd();
      box.tell();
    },
    /** Take what `put` adds to the lines, which it gives back, and `left`, the count of the ones
     * known to come before them that are not here. */
    add(put, left = 0) {
      const held = away();
      // A line written again, as a progress bar is, is no other line.
      for (const line of put()) {
        if (show(line) && !line.counted) unseen += 1;
        line.counted = true;
      }
      earlier += left;
      while (log.children.length > LINES_MAX) {
        earlier += log.firstElementChild.holds ?? 1;
        log.firstElementChild.remove();
      }
      restop();
      if (!held) toEnd();
      else if (unseen) { latest.hidden = false; latest.textContent = count(unseen, "new line"); }
    },
    /** The one looked at of `lines`, which are shown in this order: the first when they are at their
     * top, the last at their end, and in between at the same part of what is in view. */
    looked(lines) {
      if (!away()) return lines.at(-1);
      const down = log.scrollTop * log.scrollHeight / (log.scrollHeight - log.clientHeight);
      let [low, high] = [0, lines.length - 1];
      while (low < high) {
        const middle = Math.ceil((low + high) / 2);
        if (topOf(lines[middle]) <= down) low = middle;
        else high = middle - 1;
      }
      return lines[low];
    },
    /** Bring `line` to where [`looked`] finds it. */
    turnTo(line) {
      for (const other of log.querySelectorAll("[data-here]")) delete other.dataset.here;
      line.dataset.here = "";
      let after = line.nextElementSibling;
      while (after?.hidden) after = after.nextElementSibling;
      // The last one is at the end, where the lines to come are followed.
      if (after) log.scrollTop = (topOf(line) + line.offsetHeight / 2) * (log.scrollHeight - log.clientHeight) / log.scrollHeight;
      else toEnd();
    },
    /** Whether lines came before the first of these. */
    lacks: () => earlier > 0,
    /** How many lines are shown, and why there are not more. */
    count() {
      const all = log.children.length;
      const visibleLines = [...log.children].filter((line) => !line.hidden).length;
      log.dataset.empty = visibleLines ? "" : all ? "No line matches." : box.empty;
      return h("p", { class: "hint" }, [
        all > 0 && (visibleLines === all ? count(all, "line") : `${visibleLines} of ${count(all, "line")}`),
        earlier > 0 && `${earlier === Infinity ? "earlier lines" : count(earlier, "earlier line")} not shown`,
      ].filter(Boolean).join(", "));
    },
    tell() {},
  };
  return box;
}

/** How many parts a time line is cut in. */
const PARTS_OF_TIME = 120;

/** When the lines shown in `box` happened: a lane for each feed, marked where it has some, and a
 * slider over them that goes to a time. Its arrow keys go from one mark to the next. */
function timeLine(box) {
  const { log } = box;
  let lines = [];
  let first = 0;
  let span = 0;
  /** The part the slider is on, and the line it was put on with how far that scrolled the lines. */
  let part = 0;
  let here;
  let aimed;
  const names = h("div", { class: "whose", "aria-hidden": "true" });
  const lanes = h("div", { class: "lanes", "aria-hidden": "true" });
  const ends = h("div", { class: "ends", "aria-hidden": "true" });
  const slider = h("input", { type: "range", min: 0, max: PARTS_OF_TIME - 1, "aria-label": "Go to a time", oninput: () => go(Number(slider.value)) });
  const el = h("div", { class: "timeline", hidden: true }, names, h("div", { class: "marks" }, lanes, slider), ends);
  const partOf = (line) => Math.min(PARTS_OF_TIME - 1, Math.floor(((line.at - first) / span) * PARTS_OF_TIME));
  const clock = (at) => new Date(at).toLocaleString([], { ...(log.classList.contains("days") ? { day: "numeric", month: "short" } : {}), hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  const put = (line) => {
    part = partOf(line);
    slider.value = part;
    slider.setAttribute("aria-valuetext", clock(line.at));
  };
  const go = (to) => {
    const line = to < part ? lines.findLast((line) => partOf(line) <= to) ?? lines[0] : lines.find((line) => partOf(line) >= to) ?? lines.at(-1);
    here = line;
    box.turnTo(line);
    aimed = log.scrollTop;
    put(line);
  };
  log.addEventListener("scroll", () => {
    if (el.hidden || (here && Math.abs(log.scrollTop - aimed) < 1)) return;
    here = undefined;
    put(box.looked(lines));
  });
  const mark = (at, tone, share) => {
    const el = h("i", { "data-tone": tone });
    el.style.setProperty("--at", at / (PARTS_OF_TIME - 1));
    el.style.setProperty("--share", share);
    return el;
  };
  /** What a lane has in each of the parts: how many lines, and the tone that matters most. */
  const lane = (of) => {
    const parts = new Map();
    for (const line of of) {
      const held = parts.get(partOf(line)) ?? { many: 0, tone: "" };
      held.many += 1;
      const { tone } = line.dataset;
      if (tone === "refused" || (tone === "asked" && held.tone !== "refused")) held.tone = tone;
      parts.set(partOf(line), held);
    }
    return [...parts];
  };
  return {
    el,
    /** Tell the lines shown now. */
    draw() {
      const shown = [...log.children].filter((line) => !line.hidden && line.at);
      lines = shown.filter((line) => line.dataset.feed);
      first = lines[0]?.at ?? 0;
      span = (lines.at(-1)?.at ?? 0) - first;
      el.hidden = span < 1000;
      if (el.hidden) return;
      const feeds = Object.keys(FEEDS).filter((feed) => lines.some((line) => line.dataset.feed === feed)).map((feed) => [feed, lane(lines.filter((line) => line.dataset.feed === feed))]);
      const missing = [...new Set(shown.filter((line) => !line.dataset.feed && line.at >= first).map(partOf))];
      redraw(names, feeds.map(([feed]) => feed), () => feeds.map(([feed]) => h("span", {}, FEEDS[feed])));
      redraw(lanes, [feeds, missing], () => {
        const most = Math.max(...feeds.flatMap(([, parts]) => parts.map(([, { many }]) => many)));
        return feeds.map(([feed, parts]) => h("div", { "data-lane": feed },
          parts.map(([at, { many, tone }]) => mark(at, tone, Math.sqrt(many / most))),
          missing.map((at) => mark(at, "missing", 1))));
      });
      lanes.classList.toggle("lacks", box.lacks());
      redraw(ends, [first, span], () => [h("span", {}, clock(first)), h("span", {}, clock(first + span))]);
      if (!lines.includes(here)) here = undefined;
      put(here ?? box.looked(lines));
    },
  };
}

/** A line that says some are missing where it is: `holds` of them. */
const gap = (words, holds) => Object.assign(h("div", { class: "gap" }, words), { holds });
const unread = (why) => why && h("div", { class: "notice bad" }, h("p", {}, coded(why)));
/** What a session could not see of what it did, by its own account: `gaps`, each with its time. */
const unseen = (gaps) => gaps?.length > 0 && h("div", { class: "notice" }, h("p", {}, "Not everything was seen:"),
  h("ul", {}, gaps.map(({ at, said }) => h("li", {}, h("time", { datetime: new Date(at).toISOString() }, new Date(at).toLocaleTimeString([], { hourCycle: "h23" })), " ", coded(said)))));

/** Wait for `ms`, or until the person looks at the page again. */
function pause(ms) {
  return new Promise((done) => {
    const end = () => { clearTimeout(timer); document.removeEventListener("visibilitychange", seen); done(); };
    const seen = () => { if (!document.hidden) end(); };
    const timer = setTimeout(end, ms);
    document.addEventListener("visibilitychange", seen);
  });
}

/** Ask for what is new of what `args` name, for as long as `log` is on the page and there is more to
 * come: `take` is given each answer, and says when it was the last. What may come at once is asked
 * for `soon` times without a pause to notice. */
function keepAsking(name, log, args, take, lost, soon = 0) {
  const next = async () => {
    let wait = soon-- > 0 ? 100 : 1000;
    try {
      const answer = await call(name, args());
      if (!log.isConnected) return;
      if (take(answer)) return;
    } catch (e) {
      if (!log.isConnected || !token) return;
      const refused = e.status === 400 || e.status === 409;
      lost(refused ? `There is nothing to read here: ${e.message.replace(/\.$/, "")}.` : `This may be out of date. ${e.message}`, refused);
      if (refused) return;
      wait = 5000;
    }
    await pause(document.hidden ? 10000 : wait);
    next();
  };
  next();
}

const noRecord = () => h("p", { class: "help" }, "This project has no record of what it did. One is kept of each session when ", h("a", { href: RECORDS }, "the setting for it"), " is on.");

/** What a session does: its feeds in one column of time. */
function drawActivity() {
  const { pid, start } = route;
  const head = sessionHead("Activity", "What it does, as it happens.", "What it did.");
  /** What was read of each feed, as the server is to be told it. */
  const after = {};
  const absent = {};
  const silent = {};
  /** What the record of a session that ended has no whole answer for: why it cannot be read, or that
   * it stops too soon. */
  const spoilt = {};
  const short = [];
  /** What each feed could not see, which it tells whole each time. */
  const gaps = {};
  let only = "all";
  let refused = false;
  let ended = false;
  /** Whether the session left a record, and whether that is what the lines are read from. */
  let kept = false;
  let whole = false;
  let left = 0;
  let lost;
  /** Whether the session keeps what its requests carry, once it said so, and what gives their
   * button to the lines read before. */
  let keeps;
  let unopened = [];
  /** What it ran and where, as its session or the record it left says. */
  let past;
  const whose = () => {
    const { app, name } = sessionOf(pid, start) ?? past ?? {};
    return { project: projectOf(pid, start), app, name: name ?? "this project" };
  };

  const box = lineBox(`What ${nameOf(pid, start)} does`,
    (line) => (only === "all" || line.dataset.feed === only) && (!refused || ["refused", "asked"].includes(line.dataset.tone)),
    "Nothing yet. What it does shows here as it happens.");
  const { log } = box;
  /** Whether something it did may be in none of the lines. */
  const lacks = () => box.lacks() || Boolean($(".gap", log)) || [short, Object.keys(spoilt), Object.keys(silent), ...Object.values(gaps)].flat().length > 0;
  const which = h("div", { class: "segments", role: "group", "aria-label": "What to show", hidden: true });
  const sort = h("button", { class: "button", type: "button", hidden: true, onclick: () => sortRefusals(refusalsIn(log), { pid, start }, whose(), lacks()) });
  const tools = h("div", { class: "tools", hidden: true }, which,
    h("label", { class: "switch" }, h("input", { type: "checkbox", onchange: (e) => { refused = e.target.checked; box.filter(); } }), "Refused or asked only"),
    sort, box.find);
  const times = timeLine(box);
  const tally = h("div", { class: "tally" });
  const state = h("div", { class: "state", role: "status" });
  const others = h("div", {});

  const today = new Date().toDateString();
  const lineOf = (row) => {
    const at = new Date(row.at);
    if (at.toDateString() !== today) log.classList.add("days");
    const line = h("div", { "data-feed": row.feed, "data-tone": row.tone },
      h("time", { datetime: at.toISOString() }, h("i", {}, at.toLocaleDateString([], { day: "numeric", month: "short" }), " "), at.toLocaleTimeString([], { hourCycle: "h23" })),
      h("span", {}, FEEDS[row.feed] ?? row.feed), h("b", {}, row.token), h("span", { class: "what" }, row.subject));
    // The buttons are no part of what the line says.
    const says = line.textContent;
    const acts = h("span", {});
    const button = (label, shows, kind) => [" ", h("button", { class: kind ?? "why", type: "button", tabindex: -1, "aria-label": `${label} ${row.subject}`, onclick: () => shows(row, { pid, start }, whose()) }, label)];
    if (row.about) acts.append(...(row.tone === "refused" ? button("Why?", showRefused) : button("Deny", showAllowed, "why aside")));
    $(".what", line).append(acts);
    const open = () => acts.prepend(...button("Open", showTraffic));
    if (row.opens && keeps) open();
    else if (row.opens && keeps === undefined) unopened.push(open);
    return Object.assign(line, { at: row.at, says, refusal: row.tone === "refused" && row.about });
  };
  /** Put a line where it happened: an operation is told once it ends, at the time it began. */
  const place = (line) => {
    let next = null;
    for (let last = log.lastElementChild; last?.at > line.at; last = last.previousElementSibling) next = last;
    log.insertBefore(line, next);
    return line;
  };

  const theEnd = (lines) => {
    if (whole) {
      return [
        h("div", { class: "notice" }, h("p", {}, "This session has ended. This is what it left on disk."),
          short.length > 0 && h("p", { class: "help" }, `The record stops before the session does, being full or not written, for: ${short.map((feed) => FEEDS[feed]).join(", ")}.`),
          left > 0 && h("p", { class: "help" }, "All of it is read with ", h("code", {}, `sbx logs ${pid}`), ", from the folder of its project.")),
        ...Object.entries(spoilt).map(([feed, reason]) => unread(`${FEEDS[feed]}: ${reason}`)),
      ];
    }
    return h("div", { class: "notice" }, h("p", {}, "This session has ended.", lines > 0 && " What it did just before may be missing here."),
      kept ? h("button", { class: "button", type: "button", onclick: () => drawPage() }, "Read all it did")
        : noRecord());
  };

  box.tell = () => {
    const read = Object.keys(after).length;
    const lines = log.children.length;
    box.el.hidden = tools.hidden = !lines && !read;
    times.draw();
    const mute = Object.entries(silent).map(([feed, reason]) => `${FEEDS[feed]} (${reason})`);
    tally.replaceChildren(box.count());
    const denied = refusalsIn(log).reduce((sum, { times }) => sum + times, 0);
    sort.hidden = !denied;
    sort.textContent = `Sort ${count(denied, "refusal")}`;
    say(state,
      unseen(Object.values(gaps).flat()),
      mute.length > 0 && !ended && h("div", { class: "notice bad" }, h("p", {}, `It did not answer for: ${mute.join(", ")}. It may be stopped or stuck, and is asked again.`)),
      unread(lost),
      ended && theEnd(lines));
    const reasons = Object.entries(absent);
    others.replaceChildren(...(reasons.length && (!ended || whole) ? [
      h("details", { class: "more", open: others.querySelector("details")?.open ?? !read },
        h("summary", {}, read || whole ? `${count(reasons.length, "other thing")} this session ${ended ? "did" : "does"} not record` : "This session records nothing of what it does"),
        h("dl", { class: "facts" }, reasons.map(([feed, reason]) => [h("dt", {}, FEEDS[feed] ?? "Traffic"), h("dd", {}, coded(reason), feed === "traffic" && h("div", {}, h("button", { class: "button", type: "button", onclick: () => goCapture(whose()) }, "Go to the setting")))]))),
    ] : []));
  };

  const drawWhich = () => {
    const read = Object.keys(FEEDS).filter((feed) => feed in after);
    which.hidden = read.length < 2;
    if (which.dataset.of === `${read} ${only}`) return;
    which.dataset.of = `${read} ${only}`;
    which.replaceChildren(...["all", ...read].map((feed) => h("button", { type: "button", "aria-pressed": String(only === feed), onclick: () => { only = feed; drawWhich(); box.filter(); $(`[aria-pressed="true"]`, which).focus(); } }, FEEDS[feed] ?? "All")));
  };

  keepAsking("journal", log, () => ({ pid, start, project: projectOf(pid, start), after, traffic: keeps !== undefined }), (answer) => {
    ({ ended, left } = answer);
    kept = Boolean(answer.session?.did);
    whole = kept && answer.feeds.length > 0;
    if (whole) box.empty = "Nothing it did is in it.";
    for (const feed of answer.feeds) {
      delete absent[feed.name];
      delete silent[feed.name];
      if (feed.state === "read") after[feed.name] = feed.cursor;
      else if (feed.state === "absent") absent[feed.name] = feed.why;
      else if (feed.state === "silent") silent[feed.name] = feed.why;
      else if (feed.state === "unreadable") spoilt[feed.name] = feed.why;
      if (feed.cut) short.push(feed.name);
      if (feed.gaps) gaps[feed.name] = feed.gaps;
    }
    if (answer.traffic) {
      if (answer.traffic === "off") absent.traffic = "not kept — `[network] capture` says how much of each request a session keeps";
      keeps = ["headers", "bodies"].includes(answer.traffic);
      if (keeps) for (const open of unopened) open();
      unopened = [];
    }
    box.add(() => {
      const missed = answer.missed > 0 && gap(`${count(answer.missed, "event")} went by before this page could read ${answer.missed === 1 ? "it" : "them"}`, answer.missed);
      if (missed) place(Object.assign(missed, { at: answer.rows[0]?.at ?? log.lastElementChild?.at ?? 0 }));
      const lines = answer.rows.map((row) => place(lineOf(row)));
      return missed ? [missed, ...lines] : lines;
    }, left);
    lost = undefined;
    past = answer.session ?? past;
    head.update(answer.session);
    drawWhich();
    box.tell();
    return ended;
  }, (why) => { lost = why; box.tell(); });

  return h("section", { class: "activity" }, head.el, tools, times.el, box.el, tally, state, others);
}

/** What is said of the last change of a file. */
const CHANGES = { write: "Written", create: "Created or moved in", remove: "Deleted", rename: "Moved out" };

/** A table of files. A row stays the same element from one reading to the next, and only what is new
 * is put in: what a person selected in it, and what the keyboard is on, stay as they are. */
function fileTable(label) {
  const rows = new Map();
  const body = h("tbody", {});
  const when = (at) => {
    const on = new Date(at);
    const sameDay = on.toDateString() === new Date().toDateString();
    return h("time", { datetime: on.toISOString() }, on.toLocaleString([], { ...(sameDay ? {} : { day: "numeric", month: "short" }), hour: "2-digit", minute: "2-digit", hourCycle: "h23" }));
  };
  return {
    el: h("table", { class: "files", "aria-label": label },
      h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "File"), h("th", { scope: "col" }, "Last change"))), body),
    show(files) {
      const shown = new Set(files.map(({ path }) => path));
      for (const [path, { el }] of rows) if (!shown.has(path)) { el.remove(); rows.delete(path); }
      files.forEach((file, i) => {
        let row = rows.get(file.path);
        if (!row) {
          const change = h("td", {});
          row = { el: h("tr", {}, h("th", { scope: "row" }, h("code", {}, file.path), file.later && h("small", {}, `Run by ${file.later}`)), change), change };
          rows.set(file.path, row);
        }
        redraw(row.change, [file.change, file.at], () => [CHANGES[file.change] ?? file.change, " ", when(file.at)]);
        if (body.children[i] !== row.el) body.insertBefore(row.el, body.children[i] ?? null);
      });
    },
  };
}

/** The files a session wrote in its project, those that run later outside the sandbox first. */
function drawFiles() {
  const { pid, start } = route;
  const head = sessionHead("Files written", "What it writes in the project, to read before you run any of it.", "What it wrote in the project, to read before you run any of it.");
  /** The last change of each file, by its path. */
  const files = new Map();
  const after = {};
  const words = h("input", { type: "search", placeholder: "Find a file", "aria-label": "Find a file", oninput: () => draw() });
  const tally = h("p", { class: "hint", role: "status" });
  const tools = h("div", { class: "tools", hidden: true }, tally, words);
  const state = h("div", { class: "state", role: "status" });
  const notes = h("div", {});
  const [later, others, gone] = ["Read these first", "The files", "No longer there"].map(fileTable);
  const first = h("section", { class: "wrote" }, h("h2", {}, "Read these first"), h("p", { class: "help" }, "By their names, something runs them later on your machine or with your secrets, with no sandbox around it."), later.el);
  const othersTitle = h("h2", {});
  const rest = h("section", { class: "wrote" }, othersTitle, others.el);
  const leftTitle = h("summary", {});
  const left = h("details", { class: "more" }, leftTitle, gone.el);
  const unwatched = h("li", {});
  /** What the list cannot hold, whatever is in it. */
  const limits = h("details", { class: "more" },
    h("summary", {}, "What this list does not tell"),
    h("ul", {},
      h("li", {}, "Any file runs when a command you type uses it: the ones named first are where to start, and not all there is to read."),
      unwatched,
      h("li", {}, "The project is watched, and not the session: what your editor or another session writes there is listed too."),
      h("li", {}, "Every change is listed one by one with ", h("code", {}, `sbx fs logs ${pid}`), ", from the folder of the project.")));
  const shown = h("div", {}, notes, first, rest, left, limits);
  let feed;
  let ended = false;
  let kept = false;
  /** Whether the list is of all its record holds, and not of what a page saw go by. */
  let whole = false;
  let most;
  let more = false;
  let missed = 0;
  /** What it could not see, which it tells whole each time. */
  let gaps;
  let lost;

  const write = (el, text) => { if (el.textContent !== text) el.textContent = text; };
  const draw = () => {
    const text = words.value.trim().toLowerCase();
    // Where the console does not know whether it is a folder, the files in it tell.
    const folders = new Set();
    for (const path of files.keys()) for (let cut = path.lastIndexOf("/"); cut > 0 && !folders.has(path.slice(0, cut)); cut = path.lastIndexOf("/", cut - 1)) folders.add(path.slice(0, cut));
    const all = [...files.values()].filter(({ path, folder }) => !(folder ?? folders.has(path)));
    const fits = all.filter(({ path }) => path.toLowerCase().includes(text)).sort((a, b) => (a.path < b.path ? -1 : 1));
    const parts = [fits.filter((file) => file.later), fits.filter((file) => !file.later && !file.gone), fits.filter((file) => file.gone)];
    [later, others, gone].forEach((table, i) => table.show(parts[i]));
    [first, rest, left].forEach((el, i) => { el.hidden = !parts[i].length; });
    write(othersTitle, parts[0].length ? "The other files" : "The files");
    write(leftTitle, `${count(parts[2].length, "file is", "files are")} no longer there`);
    write(tally, `${fits.length === all.length ? "" : `${fits.length} of `}${count(all.length, "file")}`);
    const read = "fs" in after || feed?.state === "read";
    tools.hidden = !all.length;
    limits.hidden = !read;
    redraw(notes, [missed, gaps, feed?.cut, feed?.state, more, all.length > 0, fits.length > 0, ended, whole], () => [
      unseen(gaps),
      missed > 0 && h("div", { class: "notice" }, h("p", {}, `${count(missed, "change")} went by before this page could read ${missed === 1 ? "it" : "them"}: a file may be missing here.`)),
      feed?.cut && h("div", { class: "notice" }, h("p", {}, "The record stops before the session does, being full or not written: what was done after that is not listed.")),
      more && h("div", { class: "notice" }, h("p", {}, `Only ${count(most, "file")} are listed: those something runs later, then the latest ones.`)),
      all.length > 0 && !fits.length && h("p", { class: "help" }, "No file matches."),
      !all.length && read && h("div", { class: "notice" }, h("p", {}, ended ? "No file it wrote is recorded." : "Nothing yet. A file shows here once it is written.")),
      feed?.state === "absent" && (!ended || whole) && h("div", { class: "notice" }, h("p", {}, `This session ${ended ? "did not record the files it wrote" : "does not record the files it writes"}.`), h("p", { class: "help" }, coded(feed.why))),
    ]);
    redraw(state, [feed, lost, ended, whole, kept, files.size > 0], () => [
      feed?.state === "silent" && !ended && h("div", { class: "notice bad" }, h("p", {}, `It did not answer (${feed.why}). It may be stopped or stuck, and is asked again.`)),
      feed?.state === "gone" && !ended && h("div", { class: "notice bad" }, h("p", {}, "The session does not tell what it writes any more: what comes next is not listed.")),
      feed?.state === "unreadable" && unread(feed.why),
      unread(lost),
      ended && h("div", { class: "notice" }, h("p", {}, "This session has ended.", whole ? " This is what it left on disk." : files.size > 0 && " What it wrote just before may be missing here."),
        !whole && (kept ? h("button", { class: "button", type: "button", onclick: () => drawPage() }, "Read all it wrote") : noRecord())),
    ]);
  };

  keepAsking("written", shown, () => ({ pid, start, project: projectOf(pid, start), after }), (answer) => {
    ({ ended, most } = answer);
    kept = Boolean(answer.session?.did);
    whole = kept && Boolean(answer.feed);
    if (answer.feed?.state === "read" && !ended) after.fs = answer.feed.cursor;
    // The cursor is not for the person.
    feed = answer.feed && { ...answer.feed, cursor: undefined };
    gaps = feed?.gaps ?? gaps;
    missed += answer.missed;
    more ||= answer.more;
    redraw(unwatched, answer.unwatched, () => ["Nothing is told of what is written under ", ...answer.unwatched.flatMap((name, i, all) => [i > 0 && (i === all.length - 1 ? " and " : ", "), h("code", {}, name)]), "."]);
    for (const file of answer.files) files.set(file.path, file);
    if (files.size > most) {
      more = true;
      // The ones that run later stay the longest.
      const oldest = [...files.values()].sort((a, b) => Boolean(a.later) - Boolean(b.later) || a.at - b.at);
      for (const { path } of oldest.slice(0, files.size - most)) files.delete(path);
    }
    lost = undefined;
    head.update(answer.session);
    draw();
    return ended;
  }, (why) => { lost = why; draw(); });

  return [head.el, state, tools, shown];
}

/** Writes text at the end of `log`, line by line. A carriage return has the line written again, as a
 * progress bar asks for; the text comes in parts, which may end anywhere. */
function lineWriter(log) {
  let line;
  let again = false;
  /** How many characters of the line are drawn, and the word on the ones that are not. */
  let drawn;
  let rest;
  const clear = () => { line.replaceChildren(); drawn = 0; rest = undefined; };
  const add = (piece) => {
    const fits = piece.slice(0, LINE_MAX - drawn);
    drawn += fits.length;
    if (fits) line.append(visible(fits));
    if (fits.length === piece.length) return;
    if (!rest) { line.append(rest = h("span", { class: "rest" })); rest.holds = 0; }
    rest.holds += piece.length - fits.length;
    rest.textContent = ` … ${count(rest.holds, "more character")} not shown`;
  };
  return {
    /** The lines `text` adds, or writes on. */
    write(text) {
      const put = new Set();
      const open = () => { if (!line) { log.append(line = h("div", {})); clear(); } put.add(line); };
      text.split("\n").forEach((part, i) => {
        if (i) { open(); line = undefined; again = false; }
        part.split("\r").forEach((piece, j) => {
          if (j) again = true;
          if (!piece) return;
          open();
          if (again) clear();
          again = false;
          add(piece);
        });
      });
      return put;
    },
    /** What comes next does not follow what was written. */
    skip() {
      log.append(gap("Earlier output is not shown here", Infinity));
      line = undefined;
      again = false;
    },
  };
}

/** What a detached session prints, as text: a page has no terminal to act on the rest. */
function drawOutput() {
  const { pid, start } = route;
  const head = sessionHead("Output", "What it prints, as it comes.", "What it printed.");
  const box = lineBox(`What ${nameOf(pid, start)} prints`, () => true, "Nothing yet. What it prints shows here as it comes.");
  const { log } = box;
  const tools = h("div", { class: "tools" }, box.find);
  const tally = h("div", { class: "tally" });
  const state = h("div", { class: "state", role: "status" });
  let from = null;
  let ended = false;
  let refused = false;
  /** Whether what it printed is on disk, and whether some of it is not on this page. */
  let kept = true;
  let cut = false;
  let lost;
  const lines = lineWriter(log);

  box.tell = () => {
    box.el.hidden = tools.hidden = (!kept || refused) && !log.children.length;
    tally.replaceChildren(box.count());
    say(state,
      unread(lost),
      ended && h("div", { class: "notice" }, h("p", {}, "This session has ended."),
        !kept && h("p", { class: "help" }, "What it printed is not on this machine any more. Only a session that runs in the background leaves it there, and the latest hundred of them are kept."),
        cut && h("p", { class: "help" }, "All of it is read with ", h("code", {}, `sbx session logs ${pid} --all`), ".")));
  };

  keepAsking("output", log, () => ({ pid, start, project: projectOf(pid, start), from }), (answer) => {
    ({ ended } = answer);
    kept = answer.text !== null;
    cut ||= answer.cut;
    if (ended) box.empty = "It printed nothing.";
    box.add(() => {
      if (answer.cut) lines.skip();
      return lines.write(answer.text ?? "");
    });
    from = answer.next;
    lost = undefined;
    head.update(answer.session);
    box.tell();
    return ended;
  }, (why, no) => { lost = why; refused = no; box.tell(); });

  return h("section", { class: "activity" }, head.el, tools, box.el, tally, state);
}

// ---------------------------------------------------------------- the tasks of a session

/** What a session says of a task, by the label it gives each, in the order they are drawn. */
const TASK_FACTS = {
  declared: "Runs", spawn: "May start", network: "Reaches", packages: "Tools", output: "Leaves files in",
  timeout: "Time limit", max_output: "Output kept", stdout: "Its output", stderr: "Its errors", "declared in": "Declared in",
};
/** What is drawn in another way than as one of them. */
const TASK_TOLD = ["operation", "description", "parameters", "credentials", "env_allow"];

function drawTaskFacts({ facts, secrets }) {
  const rows = facts.filter(([label]) => !TASK_TOLD.includes(label)).map(([label, value, from]) => {
    const started = label.endsWith(" spawns") && `${label.slice(0, -" spawns".length)} may start`;
    const hides = label === "stdout" || label === "stderr";
    return { label, name: TASK_FACTS[label] ?? (started || label), code: ["declared", "output"].includes(label), from,
      // A stream that is shown needs no word.
      value: hides ? value === "hide" && "Hidden from whoever runs it" : label === "max_output" ? `${size(Number(value))} of each stream` : value };
  }).filter(({ value }) => value);
  const order = Object.keys(TASK_FACTS);
  const place = ({ label }) => (order.includes(label) ? order.indexOf(label) : order.indexOf("spawn") + 0.5);
  rows.sort((a, b) => place(a) - place(b));
  return h("dl", { class: "facts reach" },
    rows.map(({ name, value, code, from }) => [h("dt", {}, name), h("dd", {}, code ? h("code", {}, value) : value, from && h("span", { class: "from" }, ` (${from})`))]),
    secrets.length > 0 && [h("dt", {}, "Secrets"), h("dd", {}, secrets.map(({ name, to, description }) => h("div", {}, h("code", {}, name), to ? `, added to its requests to ${to}` : ", in its environment", description && `. ${description}`)))]);
}

/** A form that runs the task `name` of the session `about` with what is typed in it, then has `ran`
 * shown its number. Any value may be a secret: it is held by its field alone. */
function drawTaskForm(about, name, { params, env }, ran) {
  const failed = h("div", { role: "status" });
  const submits = (e) => {
    if (e.key !== "Enter" || e.shiftKey || e.isComposing) return;
    e.preventDefault();
    form.requestSubmit();
  };
  const draw = (params, kind) => params.map(({ name: param, choices, pattern, default: held }) => {
    const id = freshId();
    const needed = kind === "params" && held === null;
    const input = choices
      ? h("select", { id, required: needed }, needed && h("option", { value: "" }, "Choose one"), choices.map((choice, i) => h("option", { value: i, selected: choice === held }, choice || "Nothing")))
      : h("textarea", { id, class: "mono grows", rows: 1, required: needed, autocomplete: "off", autocapitalize: "off", spellcheck: "false", value: held ?? "", "aria-describedby": pattern ? `${id}-help` : null, onkeydown: submits });
    // A field left as it was is not sent, and the task then takes its default.
    const given = () => {
      const value = choices ? choices[input.value] : input.value;
      return value === (held ?? "") && !needed ? [] : [[param, value]];
    };
    return { kind, given, typed: !choices, el: h("div", { class: "field" },
      h("div", { class: "field-head" }, h("label", { for: id }, param), needed && h("span", { class: "needed" }, "has to be filled")), input,
      pattern && h("p", { class: "hint", id: `${id}-help` }, "It has to match ", h("code", {}, pattern), ".")) };
  });
  const fields = [...draw(params, "params"), ...draw(env.map((name) => ({ name, default: "" })), "env")];
  const of = (kind) => fields.filter((field) => field.kind === kind);
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault();
    const go = $("button", form);
    go.disabled = true;
    failed.replaceChildren();
    try {
      const [params, env] = ["params", "env"].map((kind) => Object.fromEntries(of(kind).flatMap(({ given }) => given())));
      const { id } = await call("invoke", { ...about, task: name, params, env });
      await ran(id);
    } catch (error) {
      failed.replaceChildren(unread(error.message));
    }
    go.disabled = false;
  } },
  params.length > 0 && h("div", { class: "fields" }, of("params").map(({ el }) => el)),
  env.length > 0 && [h("h3", {}, "Variables it accepts"), h("p", { class: "help" }, "One left empty is not set."), h("div", { class: "fields" }, of("env").map(({ el }) => el))],
  h("div", { class: "row end" }, fields.some(({ typed }) => typed) && h("p", { class: "hint" }, "Shift+Enter starts a new line."), h("button", { class: "button primary" }, "Run it")),
  failed);
  return form;
}

/** What a run left of one of its streams, of which only the end is drawn when it is long. */
function drawLeft(label, stream, all) {
  if (!stream) return h("p", { class: "help" }, `${label}: hidden by what declares the task.`);
  if (!stream.text) return null;
  const lines = stream.text.split("\n");
  const cut = stream.cut || lines.length > LINES_MAX;
  const log = h("div", { class: "diff journal printed", role: "group", "aria-label": label, tabindex: 0 });
  lineWriter(log).write(lines.slice(-LINES_MAX).join("\n"));
  return [h("h3", {}, label), cut && h("p", { class: "help" }, "Only its end is here. All of it is read with ", h("code", {}, all), "."), log];
}

/** The tasks a running session offers, and their runs. */
function drawTasks() {
  const { pid, start } = route;
  const about = { pid, start };
  const head = sessionHead("Tasks", "What it may have run by name, each time in a sandbox of its own. You can run one as well.", "What it could have run by name.");
  const offers = h("div", { class: "entries" }, h("p", { class: "help" }, "Reading its tasks…"));
  const runs = h("div", { class: "entries" });
  const none = h("p", { class: "help" }, "None yet. Each run shows here, whoever asks for it.");
  const earlier = h("p", { class: "hint", hidden: true });
  const state = h("div", { class: "state", role: "status" });
  const rows = new Map();
  /** The runs asked for here, whose end is told. */
  const mine = new Set();

  const offer = ({ name, description, missing }) => {
    const inside = h("div", { class: "inside" });
    const read = async () => {
      inside.replaceChildren(h("p", { class: "help" }, "Reading what it takes…"));
      try {
        const task = await call("task", { ...about, task: name });
        inside.replaceChildren(...[
          missing && h("div", { class: "notice" }, h("p", {}, "It fails until the tools it needs are installed as it declares them: ", h("code", {}, missing), ".")),
          drawTaskFacts(task),
          drawTaskForm(about, name, task, ran),
        ].filter(Boolean));
      } catch (e) {
        inside.replaceChildren(unread(e.message), h("div", { class: "row end" }, h("button", { class: "button", type: "button", onclick: read }, "Read again")));
      }
    };
    // Once: what is typed in it stays when it is folded.
    const el = h("details", { class: "entry", ontoggle: (e) => { if (e.target === el && el.open && !inside.children.length) read(); } },
      h("summary", {}, h("b", {}, name), h("span", { class: "about" }, description)), inside);
    return el;
  };

  const readOffers = async () => {
    try {
      const { tasks } = await call("tasks", about);
      offers.replaceChildren(...tasks.map(offer));
      if (tasks.length === 1) offers.firstElementChild.open = true;
    } catch (e) {
      // What asks for the runs says that there is nothing to read here.
      offers.replaceChildren(...(e.status === 409 ? [] : [unread(e.message), h("div", { class: "row end" }, h("button", { class: "button", type: "button", onclick: readOffers }, "Read again"))]));
    }
  };

  /** How a run goes, or went. */
  const how = (run) => {
    if (!run.state) return run.stopping ? "Stopping" : `Running for ${run.for}`;
    if (run.state === "refused") return "Refused";
    return `${{ finished: run.exit === 0 ? "Done in" : `Failed with ${run.exit} in`, stopped: "Stopped after", "timed out": "Out of time after" }[run.state]} ${run.for}`;
  };
  const result = async (row, inside) => {
    const { run } = row;
    inside.replaceChildren(h("p", { class: "help" }, "Reading what it left…"));
    try {
      const left = await call("result", { ...about, id: run.id });
      const all = `sbx task result ${run.id} --session ${pid}`;
      const printed = [drawLeft("What it printed", left.stdout, all), drawLeft("Its errors", left.stderr, all)];
      inside.replaceChildren(...[
        left.error && h("p", { class: "help" }, coded(left.error)),
        !left.error && !printed.some(Boolean) && h("p", { class: "help" }, "It printed nothing."),
        !left.error && printed,
        left.truncated && h("p", { class: "help" }, "It printed more than its task keeps, and the rest is lost."),
        left.redacted > 0 && h("p", { class: "help" }, `${count(left.redacted, "secret value was", "secret values were")} taken out of it.`),
        left.output && h("p", { class: "help" }, `It left ${size(left.output.bytes)} in `, h("code", {}, left.output.path), ", as its session sees it."),
        left.refused.length > 0 && h("div", { class: "notice" }, h("p", {}, "It was kept from starting:"), h("ul", {}, left.refused.map(({ caller, target }) => h("li", {}, h("code", {}, target), caller && [", asked for by ", h("code", {}, caller)]))), left.refused_more && h("p", {}, `And others, past the first ${left.refused.length}.`)),
      ].flat(Infinity).filter(Boolean));
    } catch (e) {
      inside.replaceChildren(unread(e.message), h("div", { class: "row end" }, h("button", { class: "button", type: "button", onclick: () => row.draw() }, "Read again")));
    }
  };
  const halt = async (button, { id, task }) => {
    if (!(await ask(`Stop this run of ${task}?`, "It ends where it is. What it printed so far is kept.", "Stop it"))) return;
    button.disabled = true;
    try {
      const { now } = await call("halt", { ...about, id });
      toast({ stopped: `Stopped ${task}`, stopping: `${task} is asked to stop`, finished: `${task} had already ended` }[now]);
    } catch (error) {
      button.disabled = false;
      inform("It was not stopped", [error.message]);
    }
    await read();
  };
  const runRow = () => {
    const says = h("span", { class: "about" });
    const inside = h("div", { class: "inside" });
    const [task, id] = [h("b", {}), h("span", { class: "no" })];
    const row = {
      el: h("details", { class: "entry", ontoggle: (e) => { if (e.target === row.el && row.el.open) row.draw(); } }, h("summary", {}, task, id, says), inside),
      draw() {
        const { run } = row;
        if (run.state === "refused") inside.replaceChildren(h("p", {}, "It did not run: ", coded(run.refused), "."));
        else if (!run.detached) inside.replaceChildren(h("p", { class: "help" }, "It was asked for in the sandbox, which is given what it prints."));
        else if (!run.state) inside.replaceChildren(h("p", { class: "help" }, "What it prints is read here once it is over."));
        else return result(row, inside);
        if (!run.state) inside.append(h("div", { class: "row end" }, h("button", { class: "button danger", type: "button", onclick: (e) => halt(e.target, run) }, "Stop it")));
      },
      take(run) {
        const was = row.run;
        row.run = run;
        const told = [how(run), run.state && ago((Date.now() - run.at) / 1000)].filter(Boolean).join(", ");
        if (says.textContent !== told) says.textContent = told;
        says.classList.toggle("bad", Boolean(run.state) && (run.state !== "finished" || run.exit !== 0));
        if (!was) { task.textContent = visible(run.task); id.textContent = run.id === null ? "" : `#${run.id}`; }
        if (was?.state === run.state) return;
        if (was && row.el.open) row.draw();
        if (was && mine.has(run.id)) toast(`${run.task}: ${how(run).toLowerCase()}`);
      },
    };
    return row;
  };

  const take = (answer) => {
    head.update();
    if (answer.ended) {
      offers.replaceChildren(h("p", { class: "help" }, "They went with it."));
      say(state, h("div", { class: "notice" }, h("p", {}, "This session has ended.")));
      return true;
    }
    // By its number, which it was given as it started, a run keeps its place when it is over. A
    // request that was given none comes after the ones it was refused after.
    let last = 0;
    const placed = [...answer.over].reverse().map((run) => {
      last = Math.max(last, run.id ?? 0);
      return { run, key: run.id ?? `refused-${run.entry}`, place: run.id ?? last + 0.5 };
    });
    placed.push(...answer.running.map((run) => ({ run, key: run.id, place: run.id })));
    placed.sort((a, b) => b.place - a.place || b.run.entry - a.run.entry);
    const kept = new Set(placed.map(({ key }) => key));
    for (const [key, { el }] of rows) if (!kept.has(key)) { el.remove(); rows.delete(key); }
    placed.forEach(({ run, key }, i) => {
      if (!rows.has(key)) rows.set(key, runRow());
      const row = rows.get(key);
      row.take(run);
      if (runs.children[i] !== row.el) runs.insertBefore(row.el, runs.children[i] ?? null);
    });
    none.hidden = placed.length > 0;
    earlier.hidden = !answer.earlier;
    earlier.textContent = `${count(answer.earlier, "earlier run")} not shown.`;
    say(state);
    return false;
  };
  const read = async () => take(await call("invocations", about));
  /** Show the run that was just asked for. */
  const ran = async (id) => {
    mine.add(id);
    // The list asks again by itself, and says when it is given no answer.
    if (await readAgain(read)) return toast("It has started, and shows with the runs once they can be read.");
    const row = rows.get(id);
    if (!row) return;
    row.el.open = true;
    $("summary", row.el).focus({ preventScroll: true });
    row.el.scrollIntoView({ block: "nearest" });
  };

  readOffers();
  keepAsking("invocations", runs, () => about, take, (why) => {
    none.hidden = true;
    say(state, unread(why));
  });
  return h("section", { class: "tasks" }, head.el, state,
    h("div", { class: "two" },
      h("div", {}, h("h2", {}, "What it offers"), offers),
      h("div", {}, h("h2", {}, "Runs"), none, runs, earlier)));
}

// ---------------------------------------------------------------- where the project connected

/** What became of a request, by the name its count has, in the order they are drawn. */
const DECIDED = { allow: "Allowed", deny: "Refused", blocked: "Stopped" };
const requestsOf = (row) => Object.keys(DECIDED).reduce((sum, what) => sum + row[what], 0);

/** Every address the sandboxes of the project asked for, with how often each was let through. */
function drawConnections() {
  const shown = h("div", {});
  const status = h("div", { role: "status" });
  const apps = h("select", { "aria-label": "Whose connections", onchange: () => { app = apps.value; read(); } });
  const words = h("input", { type: "search", placeholder: "Find an address", "aria-label": "Find an address", oninput: () => draw() });
  const refused = h("input", { type: "checkbox", onchange: () => draw() });
  const recent = h("input", { type: "checkbox", checked: route.view === "new", onchange: () => draw() });
  const tools = h("div", { class: "tools", hidden: true }, apps, h("label", { class: "switch" }, refused, "Refused or stopped only"), h("label", { class: "switch" }, recent, "New only"), words);
  const again = h("button", { class: "button", type: "button", onclick: () => read() }, "Read again");
  const clear = h("button", { class: "button danger", type: "button", hidden: true, onclick: () => forget() }, "Clear the counters");
  let app = "";
  let told;
  let turn = 0;

  // The project a file counts for is told in the file, so one that cannot be read may be of this one.
  const missed = () => told.unread.length > 0 && h("div", { class: "notice bad missed" },
    h("p", {}, "These files could not be read. What they count may be of this project, and is not shown."),
    h("ul", {}, told.unread.map((file) => h("li", {}, file))));

  const line = (name, row, most) => {
    const bar = h("span", { class: "parts", "aria-hidden": "true" }, Object.keys(DECIDED).filter((what) => row[what]).map((what) => h("i", { class: what })));
    bar.style.setProperty("--part", `${(100 * requestsOf(row)) / most}%`);
    [...bar.children].forEach((part) => part.style.setProperty("--of", row[part.className]));
    const to = `https://${name.includes(":") ? `[${name}]` : name}`;
    const check = row !== told.others && row.deny > 0 && h("a", { class: "check", "aria-label": `Check it: ${name}`, href: `#/checks/site/${enc(app || "-")}/${enc(to)}` }, "Check it");
    return h("tr", {}, h("th", { scope: "row" }, name, check && " ", check, row.new != null && h("small", {}, `First reached ${ago(row.new)}`)), h("td", {}, bar), Object.keys(DECIDED).map((what) => h("td", { "data-of": what, "data-none": row[what] === 0 }, row[what].toLocaleString())));
  };
  const draw = () => {
    const text = words.value.trim().toLowerCase();
    const rows = told.hosts.filter((row) => row.host.toLowerCase().includes(text) && (!refused.checked || row.deny + row.blocked > 0) && (!recent.checked || row.new != null));
    const most = Math.max(1, ...told.hosts.map(requestsOf), told.others ? requestsOf(told.others) : 0);
    const others = told.others && !text && !recent.checked && (!refused.checked || told.others.deny + told.others.blocked > 0);
    say(status, h("p", { class: "hint" }, rows.length === told.hosts.length ? count(told.hosts.length, "address", "addresses") : `${rows.length} of ${count(told.hosts.length, "address", "addresses")}`,
      `, ${count([...told.hosts, told.others].filter(Boolean).reduce((sum, row) => sum + requestsOf(row), 0), "request")} in all.`));
    shown.replaceChildren(...[
      missed(),
      rows.length + Boolean(others) > 0 && h("table", { class: "counts" },
        h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Address"), h("td", {}), Object.values(DECIDED).map((label) => h("th", { scope: "col" }, label)))),
        h("tbody", {}, rows.map((row) => line(row.host, row, most)), others && line("Other addresses", told.others, most))),
      others && h("p", { class: "hint" }, "Past a number of addresses, the ones that follow are counted together."),
      h("p", { class: "hint" }, "Refused is by a rule, or by you. Stopped is by a guard of sbx, whatever the rules allow: an address of a private network, a secret on its way out, a request made for another host than the one it was sent to."),
      told.resolutions > 0 && h("p", { class: "hint" }, `${count(told.resolutions, "name was", "names were")} looked up beside them, which is no connection.`),
    ].filter(Boolean));
  };
  const read = async () => {
    const mine = ++turn;
    try {
      const answer = await call("counts", { project, app: app || undefined });
      if (mine !== turn) return;
      told = answer;
    } catch (error) {
      if (mine !== turn) return;
      tools.hidden = clear.hidden = true;
      shown.replaceChildren(unread(error.message));
      return;
    }
    // The app the list is on stays the one chosen when nothing is counted for it any more.
    const names = new Set(["", ...told.apps, app]);
    apps.replaceChildren(...[...names].map((name) => h("option", { value: name, selected: name === app }, name || "Every session")));
    apps.hidden = names.size === 1;
    const none = !told.hosts.length && !told.others && !told.resolutions;
    tools.hidden = none && !app;
    clear.hidden = none;
    if (!none) return draw();
    status.replaceChildren();
    shown.replaceChildren(missed() || "", h("div", { class: "notice" },
      h("p", {}, app ? `Nothing is counted for ${app}.` : "Nothing is counted for this project yet."),
      h("p", { class: "help" }, "A session is counted when rules decide where it connects, unless ", h("a", { href: `${linkTo({ kind: "project" }, "network")}/network.stats` }, "the count is turned off"), ".")));
  };
  const forget = async () => {
    const sure = await ask(app ? `Clear what is counted for ${app}?` : "Clear what is counted for this project?",
      ["The counts of the sessions that ended go for good. A session that runs keeps its own, and they show here again at its next request."], "Clear them");
    if (!sure) return;
    try {
      const { done, kept } = await call("clear", { project, app: app || undefined });
      await read();
      if (kept.length) return inform("These files could not be cleared", kept);
      toast(done ? "The counters are cleared" : "They are being written by a launch, and are cleared once it is done", !done);
    } catch (error) {
      inform("The counters were not cleared", [error.message]);
    }
  };
  read();
  return [
    h("div", { class: "titled" }, h("h1", {}, "Connections"), h("div", { class: "row" }, again, clear)),
    h("p", { class: "lead" }, "Every address the sandboxes of this project asked for, and how often each was let through."),
    tools, status, shown,
  ];
}

// ---------------------------------------------------------------- a command run here

/** Put what the run `id` says into `box`, as the call `name` tells it, for as long as the page shows
 * it. `take` is given the run each time, and says when nothing more comes. */
function followRun(name, id, box, take, fail) {
  const lines = lineWriter(box.log);
  let from = 0;
  keepAsking(name, box.log, () => ({ id, from }), (answer) => {
    // It was left, or followed by another, from another page of this console.
    if (answer.run?.id !== id) { drawPage(); return true; }
    box.add(() => {
      if (answer.cut) lines.skip();
      return lines.write(answer.text);
    });
    from = answer.next;
    return take(answer.run);
  }, fail);
}

/** Turn the page to `href` once `answer` has come, unless the person went to another meanwhile. */
async function turnTo(href, answer) {
  const from = location.hash;
  await answer;
  // What was run may have added or removed what the menu counts.
  await readAgain(readOverview);
  if (location.hash === from) {
    history.replaceState(null, "", href);
    route = readRoute();
    await drawPage();
  }
  listen();
}

/** Be done with the run `id`, after what there is to do `first`: `href` is then the page for another. */
const leaveRun = (id, href, first) => turnTo(href, Promise.resolve(first?.()).then(() => call("leave", { id })));

// ---------------------------------------------------------------- a terminal

/** The keys that move, by the letter a terminal sends for each. */
const MOVES = { ArrowUp: "A", ArrowDown: "B", ArrowRight: "C", ArrowLeft: "D", End: "F", Home: "H", F1: "P", F2: "Q", F3: "R", F4: "S" };
/** The other keys with no character, by the number a terminal sends for each. */
const NUMBERED = { Insert: 2, Delete: 3, PageUp: 5, PageDown: 6, F5: 15, F6: 17, F7: 18, F8: 19, F9: 20, F10: 21, F12: 24 };
/** The characters that Ctrl makes a control of, and that are no letter. */
const CONTROL_KEYS = { " ": 0, "@": 0, "2": 0, "[": 27, "3": 27, "\\": 28, "4": 28, "]": 29, "5": 29, "^": 30, "6": 30, "_": 31, "/": 31, "7": 31, "?": 127, "8": 127 };

/** What a terminal sends for the key `e`, whose arrows are the ones of an `application` when it asked
 * for them. Nothing for a key whose character the field receives, or that the browser is to have. */
function keySent(e, application) {
  if (e.isComposing || e.metaKey || e.getModifierState?.("AltGraph")) return undefined;
  const { key, shiftKey: shift, altKey: alt, ctrlKey: ctrl } = e;
  const held = 1 + shift + 2 * alt + 4 * ctrl;
  if (key in MOVES) {
    if (held > 1) return `\x1b[1;${held}${MOVES[key]}`;
    return `\x1b${application || key.startsWith("F") ? "O" : "["}${MOVES[key]}`;
  }
  if (key in NUMBERED) return `\x1b[${NUMBERED[key]}${held > 1 ? `;${held}` : ""}~`;
  const escape = alt ? "\x1b" : "";
  switch (key) {
    // A new line that is not the end of what is typed is the same key with Alt, which is what the
    // programs that tell the two apart read.
    case "Enter": return shift || alt ? "\x1b\r" : "\r";
    case "Tab": return shift ? "\x1b[Z" : ctrl ? undefined : `${escape}\t`;
    case "Backspace": return escape + (ctrl ? "\b" : "\x7f");
    case "Escape": return `${escape}\x1b`;
  }
  if (key.length !== 1 || (ctrl && shift && key !== "_" && key !== "?" && key !== "@" && key !== "^")) return undefined;
  if (ctrl) {
    const letter = key.toLowerCase();
    // The browser pastes, and what it pastes is sent.
    if (letter === "v") return undefined;
    const code = letter >= "a" && letter <= "z" ? letter.charCodeAt(0) - 96 : CONTROL_KEYS[key];
    return code === undefined ? undefined : escape + String.fromCharCode(code);
  }
  // A keyboard that writes another character with Alt means that character.
  return alt && key >= " " && key <= "~" ? escape + key : undefined;
}

/** What a terminal sends for a move of the mouse on the cell at `row` and `column`. */
function mouseSent(e, button, row, column, released) {
  const held = 4 * e.shiftKey + 8 * e.altKey + 16 * e.ctrlKey;
  return `\x1b[<${button + held};${column + 1};${row + 1}${released ? "m" : "M"}`;
}

/** What a terminal sends for `text` that is pasted, which a program that asked for it is told from
 * what is typed. The end of that mark in the text itself would have the rest taken for keys, so no
 * character that begins one, or does anything but part the text, is sent with it. */
function pasted(text, marked) {
  const lines = text.replace(/\r?\n/g, "\r");
  return marked ? `\x1b[200~${lines.replace(/[^\P{Cc}\t\r]/gu, "")}\x1b[201~` : lines;
}

/** The colour `of` a character: the sixteen of the page, the cube and the greys, or one given whole. */
function colourOf(of) {
  if (typeof of !== "number") return of;
  if (of < 16) return `var(--t${of})`;
  if (of >= 232) { const grey = 8 + 10 * (of - 232); return `rgb(${grey} ${grey} ${grey})`; }
  const part = (n) => (n ? 55 + 40 * n : 0);
  const at = of - 16;
  return `rgb(${part(Math.floor(at / 36))} ${part(Math.floor(at / 6) % 6)} ${part(at % 6)})`;
}
const MARKS = [[1, "bold"], [2, "faint"], [4, "italic"], [8, "underlined"], [32, "hidden"], [64, "struck"]];

/** A part of a line of a terminal: its text, its colours and marks, and the columns it is held to. */
function runOf([text, style, columns]) {
  if (!style && !columns) return document.createTextNode(visible(text));
  const run = h("span", {}, text);
  if (style) {
    const [ink, ground, marks] = style;
    const reversed = marks & 16;
    let [front, back] = reversed ? [ground ?? "var(--stone)", ink ?? "var(--stone-ink)"] : [ink, ground];
    // The sixteen are light enough to be read on stone, so what is written on one of them in the
    // light of the text, or in none, is written in stone.
    const light = (of) => of === null || of === 7 || of === 15 || of === "var(--stone-ink)";
    if (typeof back === "number" && back < 16 && back % 8 && light(front)) front = "var(--stone)";
    if (front !== null) run.style.color = colourOf(front);
    if (back !== null) run.style.background = colourOf(back);
    for (const [mark, name] of MARKS) if (marks & mark) run.classList.add(name);
  }
  if (columns) {
    run.classList.add("held");
    run.style.width = `${columns}ch`;
  }
  return run;
}

/** Whether the terminal has the window to itself. */
const isFull = () => "full" in document.documentElement.dataset;
/** Give the terminal the whole window, or the page its place back. It is given the whole screen too
 * where the browser can leave Escape to the program: anywhere else that key would end it. */
async function fill(on) {
  if (on === isFull()) return;
  document.documentElement.toggleAttribute("data-full", on);
  terminalHead?.();
  if (!on) {
    navigator.keyboard?.unlock?.();
    if (document.fullscreenElement) await document.exitFullscreen().catch(() => {});
    return;
  }
  if (!navigator.keyboard?.lock) return;
  // Refused, it is the window alone that is filled.
  await navigator.keyboard.lock(["Escape"]).then(() => document.documentElement.requestFullscreen()).catch(() => {});
}
document.addEventListener("fullscreenchange", () => { if (!document.fullscreenElement) fill(false); });

/** The terminal `id`, for as long as it is on the page. */
function drawTerminal() {
  const id = Number(route.id);
  const title = h("h1", {}, "Terminal");
  const lead = h("p", { class: "lead" }, "Opening it.");
  // They stay as the program renames its window, which it may do many times a second.
  const asking = h("a", { class: "button waits", href: "#/requests" });
  const whole = h("button", { class: "button", type: "button", title: "Ctrl Shift F", onclick: () => { fill(!isFull()); field.focus({ preventScroll: true }); } });
  const follows = h("a", { class: "button" }, "Follow what it does");
  const closes = h("button", { type: "button", onclick: () => close() });
  const buttons = h("div", { class: "row", hidden: true }, asking, whole, follows, closes);
  const state = h("div", { class: "state", role: "status" });
  const past = h("div", { class: "past" });
  const sheet = h("div", { class: "sheet" });
  const cursor = h("i", { class: "cursor", "aria-hidden": "true", hidden: true });
  const hint = h("p", { class: "hint", id: freshId() }, h("kbd", {}, "Ctrl Shift ↑"), " leaves the terminal for the page, ", h("kbd", {}, "Ctrl Shift F"), " gives it the whole screen.");
  const field = h("textarea", { class: "keys", "aria-label": "Type in the terminal", "aria-describedby": hint.id, autocomplete: "off", autocapitalize: "off", autocorrect: "off", spellcheck: "false", rows: 1 });
  // The keys a touch keyboard has not.
  const press = (label, name, sent) => h("button", { class: "button", type: "button", "aria-label": name, onclick: () => { toEnd(); type(sent()); field.focus({ preventScroll: true }); } }, label);
  const arrow = (letter) => () => `\x1b${now.arrows ? "O" : "["}${letter}`;
  const touch = h("div", { class: "row touch", role: "group", "aria-label": "Keys" },
    press("Esc", "Escape", () => "\x1b"), press("Tab", "Tab", () => "\t"), press("Ctrl C", "Control C", () => "\x03"),
    press("↑", "Up", arrow("A")), press("↓", "Down", arrow("B")), press("←", "Left", arrow("D")), press("→", "Right", arrow("C")));
  const probe = h("span", { class: "probe", "aria-hidden": "true" }, "0".repeat(100));
  const box = h("div", { class: "terminal", role: "group", "aria-label": "Terminal" }, past, h("div", { class: "screen" }, sheet, cursor, field), probe);

  let now = { seen: 0, past: { next: 0 }, mouse: 0 };
  let over = false;
  let lost;
  let bells;

  // ---- what is typed goes one call after another, in the order it was typed
  let typing = "";
  let sending = false;
  /** Why some of it may be lost. The rest would then make another command than the one typed, so
   * nothing more is sent until the person says so. */
  let broken;
  const type = async (text) => {
    if (over || broken || !text) return;
    typing += text;
    if (sending) return;
    sending = true;
    while (typing) {
      const part = typing;
      typing = "";
      try {
        await call("type", { id, text: part });
      } catch (e) {
        // A console that is busy has read nothing of it: it is sent again, before what came since.
        if (e.status === 503) {
          tell(e.message);
          await pause(500);
          if (!over && box.isConnected) { typing = part + typing; continue; }
        }
        typing = "";
        if (!over) { broken = e.message; drawState(); }
      }
    }
    sending = false;
  };
  const typeAgain = () => { broken = undefined; drawState(); field.focus({ preventScroll: true }); };
  const chosen = () => { const of = getSelection(); return !of.isCollapsed && box.contains(of.anchorNode) ? of.toString() : ""; };
  const copy = () => { navigator.clipboard.writeText(chosen()).then(() => getSelection().removeAllRanges(), () => toast("The browser did not let it be copied.")); };

  field.addEventListener("keydown", (e) => {
    if (e.ctrlKey && e.shiftKey && e.key === "ArrowUp") { e.preventDefault(); e.stopPropagation(); $("a:not([hidden]), button", buttons).focus(); return; }
    if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "f") { e.preventDefault(); e.stopPropagation(); fill(!isFull()); return; }
    if (e.ctrlKey && !e.altKey && e.key.toLowerCase() === "c" && chosen()) { e.preventDefault(); copy(); return; }
    const sent = over ? undefined : keySent(e, now.arrows);
    // What the program reads is not for the page: Ctrl+K and Escape have a meaning in both.
    if (!over) e.stopPropagation();
    if (sent === undefined) return;
    e.preventDefault();
    toEnd();
    type(sent);
  });
  // A character comes by the field, which composes the ones made of several keys.
  const written = () => { const text = field.value; field.value = ""; type(text.replace(/\n/g, "\r")); };
  field.addEventListener("input", (e) => { if (!e.isComposing) { toEnd(); written(); } });
  field.addEventListener("compositionend", written);
  field.addEventListener("paste", (e) => { e.preventDefault(); toEnd(); type(pasted(e.clipboardData.getData("text"), now.paste)); });
  for (const [event, sent] of [["focus", "\x1b[I"], ["blur", "\x1b[O"]]) field.addEventListener(event, () => { box.classList.toggle("on", event === "focus"); if (now.focus) type(sent); });

  // ---- the mouse is the program's when it asks for it, and the person's with Shift
  const cellAt = (e) => {
    const { left, top, width, height } = sheet.getBoundingClientRect();
    const at = (from, size, count) => Math.max(0, Math.min(count - 1, Math.floor((from / size) * count)));
    return [at(e.clientY - top, height, now.height), at(e.clientX - left, width, now.columns)];
  };
  let button;
  let last = "";
  box.addEventListener("mousedown", (e) => {
    if (e.target === box && e.offsetX > box.clientWidth) return;
    if (!now.mouse || e.shiftKey || over) return;
    e.preventDefault();
    field.focus({ preventScroll: true });
    button = e.button;
    type(mouseSent(e, button, ...cellAt(e)));
  });
  box.addEventListener("mousemove", (e) => {
    if (!now.mouse || now.mouse === 1000 || over || (e.shiftKey && button === undefined)) return;
    if (button === undefined && now.mouse !== 1003) return;
    const sent = mouseSent(e, 32 + (button ?? 3), ...cellAt(e));
    if (sent !== last) type(sent);
    last = sent;
  });
  const released = (e) => {
    if (!box.isConnected) return removeEventListener("mouseup", released);
    if (button !== undefined && now.mouse) type(mouseSent(e, button, ...cellAt(e), true));
    button = undefined;
  };
  addEventListener("mouseup", released);
  box.addEventListener("contextmenu", (e) => { if (now.mouse && !e.shiftKey && !over) e.preventDefault(); });
  // A click that chose no text is for typing.
  box.addEventListener("click", () => { if (!chosen()) field.focus({ preventScroll: true }); });
  let turned = 0;
  box.addEventListener("wheel", (e) => {
    if (over || e.shiftKey || !(now.mouse || now.whole)) return;
    e.preventDefault();
    turned += e.deltaMode === 1 ? e.deltaY : e.deltaY / (sheet.offsetHeight / now.height);
    const lines = Math.trunc(turned);
    if (!lines) return;
    turned -= lines;
    const up = lines < 0;
    const once = now.mouse ? mouseSent(e, up ? 64 : 65, ...cellAt(e)) : `\x1b${now.arrows ? "O" : "["}${up ? "A" : "B"}`;
    type(once.repeat(Math.min(Math.abs(lines), now.height)));
  }, { passive: false });

  // ---- its size is the one of its place on the page
  let fitted = "";
  const fit = async () => {
    const wide = probe.getBoundingClientRect().width / 100;
    const high = probe.getBoundingClientRect().height;
    const style = getComputedStyle(box);
    const room = (of, ...sides) => of - sides.reduce((sum, side) => sum + parseFloat(style[side]), 0);
    const columns = Math.floor(room(box.clientWidth, "paddingLeft", "paddingRight") / wide);
    const rows = Math.floor(room(box.clientHeight, "paddingTop", "paddingBottom") / high);
    if (!(columns > 1 && rows > 0) || over || fitted === `${columns} ${rows}`) return;
    fitted = `${columns} ${rows}`;
    await call("fit", { id, columns, rows }).catch(() => { fitted = ""; });
  };
  let resizing;
  const resized = new ResizeObserver(() => { clearTimeout(resizing); resizing = setTimeout(() => { if (box.isConnected) { fit(); if (!away) toEnd(); } }, 60); });
  resized.observe(box);
  // The width of a character changes without the box, when its font comes or is made larger.
  resized.observe(probe);

  // ---- the last line stays in view until the person scrolls up from it
  let away = false;
  const latest = h("button", { class: "button latest", type: "button", hidden: true, onclick: () => { toEnd(); field.focus({ preventScroll: true }); } }, "Back to the end");
  const toEnd = () => { box.scrollTop = box.scrollHeight; away = false; latest.hidden = true; };
  box.addEventListener("scroll", () => { away = box.scrollHeight - box.scrollTop - box.clientHeight > 4; latest.hidden = !away; });

  const tell = (why) => { lost = why; drawState(); };
  const drawState = () => say(state, unread(lost === broken && !over ? undefined : lost), !over && broken && h("div", { class: "notice bad" },
    h("p", {}, "Some of what you typed may not have reached the program, and nothing more is sent. ", coded(broken)),
    h("p", {}, "Look at what the terminal shows before you go on."),
    h("div", {}, h("button", { class: "button", type: "button", onclick: typeAgain }, "Type again"))), over && ended());
  const line = (runs) => h("div", {}, runs.map(runOf));
  const drawPast = ({ first, from, next, lines }) => {
    const had = now.past.next;
    // Lines went by that this page was not given, or it is a page loaded anew.
    if (from > had) past.replaceChildren();
    past.append(...lines.map(line));
    while (past.children.length > next - first) past.firstElementChild.remove();
  };
  const draw = (next) => {
    drawPast(next.past);
    while (sheet.children.length > next.height) sheet.lastElementChild.remove();
    while (sheet.children.length < next.height) sheet.append(h("div", {}));
    for (const [at, runs] of next.rows) sheet.children[at].replaceChildren(...runs.map(runOf));
    // The rows a program that has ended left blank would hide what is above them.
    while (next.over && sheet.lastElementChild && !sheet.lastElementChild.textContent.trim()) sheet.lastElementChild.remove();
    past.hidden = next.whole;
    box.style.setProperty("--columns", next.columns);
    cursor.hidden = !next.cursor || Boolean(next.over);
    if (next.cursor) {
      const [row, column] = next.cursor;
      box.style.setProperty("--row", row);
      box.style.setProperty("--column", column);
    }
    if (bells !== undefined && next.bells > bells) { box.classList.remove("rung"); requestAnimationFrame(() => box.classList.add("rung")); }
    bells = next.bells;
    now = next;
    if (!away) toEnd();
  };

  /** What can be done with it, which changes when its session is listed and when it ends. */
  const drawAbout = () => {
    const { project: at, of, what, title: named } = now;
    if (!of) return;
    const session = sessionOf(of.session ?? now.pid);
    say(title, what);
    say(lead,
      named && named !== what && [h("b", {}, named), ". "], "In ", h("code", {}, at.split("/").pop() || "/"), ". ",
      over ? "" : of.session ? "The session goes on when this closes." : "It goes on when you leave this page, and ends with the console.");
    // The page tells of it at its top, which is out of sight by then.
    const asked = isFull() && $(".asks")?.dataset.words;
    say(asking, asked);
    say(whole, isFull() ? "Leave full screen" : "Full screen");
    if (session) follows.href = `#/activity/${session.pid}/${enc(session.start)}`;
    say(closes, over ? "Done" : "Close it");
    closes.className = `button${over ? "" : " danger"}`;
    const on = document.activeElement;
    [buttons.hidden, asking.hidden, follows.hidden] = [false, !asked, !session];
    if (on.hidden && buttons.contains(on)) whole.focus();
  };
  const ended = () => h("div", { class: "notice" }, h("p", {}, now.over.code === 0 ? "It has ended." : `It has ended (${now.over.why}).`));
  const close = async () => {
    if (!over && !now.of.session && !(await ask("Close this terminal?", "What runs in it is asked to end, and killed if it is still there after 10 seconds.", "Close it"))) return;
    closes.disabled = true;
    try {
      await call("close", { id });
      location.hash = "#/sessions";
      listen();
    } catch (error) {
      closes.disabled = false;
      tell(error.message);
    }
  };

  const follow = async () => {
    // What it holds is asked for whole at first, and then as it changes.
    let waits = false;
    while (box.isConnected || !waits) {
      try {
        const next = await call("screen", { id, seen: now.seen, past: now.past.next, waits: waits && !document.hidden }, waits ? left.signal : undefined);
        if (waits && !box.isConnected) return;
        waits = true;
        over = Boolean(next.over);
        draw(next);
        drawAbout();
        if (lost || over) tell(undefined);
        if (over) { field.disabled = hint.hidden = touch.hidden = true; return listen(); }
        if (document.hidden) await pause(5000);
      } catch (e) {
        if (!token || (waits && !box.isConnected)) return;
        if (e.status === 404) { over = true; box.hidden = hint.hidden = touch.hidden = true; lead.replaceChildren(h("a", { href: "#/sessions" }, "All sessions")); return say(state, h("div", { class: "notice" }, h("p", {}, "This terminal is closed."))); }
        tell(e.message);
        waits = true;
        await pause(3000);
      }
    }
  };
  follow();
  // The keyboard goes to it, as to a window that opens.
  setTimeout(() => { if (box.isConnected) { fit(); field.focus({ preventScroll: true }); } });
  terminalHead = () => box.isConnected && drawAbout();

  return h("section", { class: "activity" }, h("div", { class: "titled" }, title, buttons), lead, h("div", { class: "lines" }, box, latest), touch, hint, state);
}
/** Draws the top of the terminal on the page again, once the sessions were read. */
let terminalHead;

// ---------------------------------------------------------------- starting a session

/** What was last asked for, kept so that a start that failed is corrected and not typed again. */
const wanted = { app: undefined, command: "", args: "", observe: true, terminal: true, once: {}, learn: { net: "", proc: "", keep: "nowhere" } };
/** What one launch can be given that its settings do not say, by the option of `sbx run` that gives
 * it: one of the choices of a setting (`of`), a text, or several (`many`). */
const ONCE = [
  { flag: "--net", label: "Network", of: ["NetworkTable", "mode"] },
  { flag: "--proc", label: "Programs that may run", of: ["ProcTable", "mode"] },
  { flag: "--gui", label: "Windows", of: ["RawConfig", "gui"] },
  { flag: "--gpu", label: "Graphics card", of: ["RawConfig", "gpu"] },
  { flag: "--audio", label: "Sound and microphone", of: ["RawConfig", "audio"] },
  { flag: "--dbus", label: "Desktop services", of: ["RawConfig", "dbus"] },
  { flag: "--notify", label: "Notify me of what is refused", of: ["NotifyTable", "mode"] },
  { flag: "--env", many: true, label: "Environment variables", placeholder: "DEBUG=1", help: "The other programs of this machine can read them for as long as it runs: keep a credential out of them." },
  { flag: "--bind", many: true, label: "Folders and files shared from this machine", placeholder: "~/data:ro", help: "Read only, unless the path ends with :rw." },
  { flag: "--forward", many: true, label: "Ports opened to this machine", placeholder: "3000" },
  { flag: "--package", many: true, label: "Packages", placeholder: "hello=nix:hello" },
  { flag: "--limit", many: true, label: "Limits", placeholder: "memory_max=4G" },
  { flag: "--fs", many: true, label: "Closed project files", placeholder: "deny=prod.key", help: "With readonly= in place of deny=, a file can still be read." },
  { flag: "--seccomp", many: true, label: "System calls let through", placeholder: "ptrace" },
  { flag: "--device", many: true, label: "Devices", placeholder: "/dev/kvm" },
  { flag: "--nixpkgs", label: "Nixpkgs source", placeholder: "nixos-unstable" },
  { flag: "--config", text: true, label: "Any other setting", placeholder: '[network]\nallow = ["api.example.com"]', help: "Written as in a settings file." },
];
/** The options of the next launch, each with its value. */
const onceFlags = () => ONCE.flatMap(({ flag }) => [wanted.once[flag] ?? []].flat().filter((value) => value !== "").map((value) => [flag, value]));
/** What an app can be watched for as it runs, by how wide the rules that come of it are. */
const LEARNT = {
  net: { label: "The addresses it is refused", flag: "--net-learn", widths: { domain: "One rule for each site", path: "One for the first part of each path", exact: "One for each request" } },
  proc: { label: "The programs it runs", flag: "--proc-learn", widths: { name: "One rule for each name", path: "One for each full path" } },
};
const KEPT = { nowhere: ["Only show them to me", "--dry-run"], project: ["Add them to this project", "--local"], app: ["Add them to the app, for every project", "--global"] };
/** Whether the next launch records what it does. One that learns keeps its rules in place of it. */
const records = () => wanted.observe && !learns();
/** Why the app that is picked teaches nothing of one of them, under the settings it starts with. */
let unlearnt = {};
/** What the next launch learns, or nothing: an app alone does, in a terminal that shows it. */
const learns = () => {
  const { keep } = wanted.learn;
  const [net, proc] = ["net", "proc"].map((what) => !unlearnt[what] && wanted.learn[what]);
  return wanted.app !== undefined && wanted.terminal && (net || proc) ? { net: net || null, proc: proc || null, keep } : null;
};
/** The size a terminal has until it is on the page, which gives it its own. */
const SIZE = { columns: 100, rows: 30 };
/** The launch this page asked for: its session opens once it runs. */
let begun;

/** The words of `line` as a shell splits them, the quote it leaves open, and what stands in it that
 * a shell would act on, where nothing does here. */
function wordsOf(line) {
  const words = [];
  const acts = new Set();
  let word;
  let open = "";
  for (let i = 0; i < line.length; i += 1) {
    const c = line[i];
    const next = line[i + 1];
    if (open) {
      if (c === open) open = "";
      else if (open === '"' && c === "\\" && next !== undefined && '"\\$`'.includes(next)) { word += next; i += 1; }
      else {
        if (open === '"' && "$`".includes(c)) acts.add(c);
        word += c;
      }
    } else if (/\s/.test(c)) {
      if (word !== undefined) words.push(word);
      word = undefined;
    } else {
      if ("|&;<>()$`*?".includes(c) || (word === undefined && "~#".includes(c))) acts.add(c);
      word ??= "";
      if (c === "'" || c === '"') open = c;
      else if (c === "\\" && next !== undefined) { word += next; i += 1; }
      else word += c;
    }
  }
  if (word !== undefined) words.push(word);
  return { words, open, acts: [...acts] };
}
const quoted = (word) => (/^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replaceAll("'", "'\\''")}'`);

async function drawStart() {
  const { run: launch } = await call("starting", {});
  if (!launch) return drawStartForm();
  // What it warned of is told by its own page alone.
  if (launch.came.state !== "running" || launch.id === begun || launch.warned.length) return drawLaunch(launch);
  // Its session is listed with the others: this page is for the next one.
  await call("leave", { id: launch.id });
  return drawStartForm();
}

/** Turn the page to what the session of `launch` prints. */
const openLaunched = ({ id, came }) => leaveRun(id, `#/activity/${came.pid}/${enc(came.start)}/output`);

async function drawStartForm() {
  const view = await call("effective", { project });
  const { apps } = view;
  // The arguments of one app are not meant for another.
  const choose = (name) => {
    if (name !== undefined && name !== wanted.app) wanted.args = "";
    wanted.app = name;
  };
  if (route.app !== undefined) choose(route.app);
  if (!apps.some(({ name }) => name === wanted.app)) wanted.app = undefined;
  const stops = overview.trust === "changed";

  const what = h("div", { class: "field" });
  const where = h("div", { class: "field" });
  const line = h("div", { class: "field" });
  const gets = h("div", { class: "beside" });
  const runs = h("div", {});
  const go = h("button", { class: "button primary" }, "Start it");
  const failed = h("div", { role: "status" });

  const asked = () => wordsOf(wanted.app === undefined ? wanted.command : wanted.args);
  const drawRuns = () => {
    const { words, open, acts } = asked();
    const command = wanted.app === undefined;
    const typed = command ? wanted.command : wanted.args;
    const verb = command ? ["sbx", "run"] : ["sbx", "app", "run", wanted.app];
    const learn = learns();
    const flags = [
      !wanted.terminal && "--detach", records() && "--observe",
      ...Object.entries(LEARNT).map(([what, { flag }]) => learn?.[what] && `${flag}=${learn[what]}`), learn && KEPT[learn.keep][1],
      ...onceFlags().map(([flag, value]) => `${flag}=${value}`),
    ].filter(Boolean);
    const shell = command && wanted.terminal && !words.length;
    const sets = command && /^\w+=/.test(words[0] ?? "");
    go.disabled = stops || refused || Boolean(open) || !(command ? shell || words[0] : apps.find(({ name }) => name === wanted.app).cmd);
    runs.replaceChildren(...[
      open && h("p", { class: "hint" }, "A quote is open: close it with ", h("code", {}, open), "."),
      !open && acts.length > 0 && h("p", { class: "hint" }, "No shell reads this line: the program is given ", acts.map((c, i) => [i > 0 && " ", h("code", {}, c)]), " as written. ",
        command && h("button", { class: "quiet", type: "button", onclick: () => { wanted.command = `sh -c ${quoted(typed.trim())}`; drawLine(true); } }, "Have a shell read it")),
      !open && sets && h("p", { class: "hint" }, h("code", {}, words[0]), " is taken for the program here. To set a variable, begin with ", h("code", {}, "env"), "."),
      (!command || words[0] || shell) && h("p", { class: "hint" }, "Runs ", h("code", {}, [...verb, ...flags, ...(words.length ? ["--"] : []), ...words].map((word) => quoted(word)).join(" "))),
    ].filter(Boolean));
  };
  const drawLine = (focus) => {
    const command = wanted.app === undefined;
    const id = freshId();
    const input = h("input", {
      id, class: "mono", type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", value: command ? wanted.command : wanted.args, placeholder: command ? "npm run dev" : null,
      oninput: (e) => { wanted[command ? "command" : "args"] = e.target.value; drawRuns(); },
    });
    line.replaceChildren(
      h("div", { class: "field-head" }, h("label", { for: id }, command ? "Command" : "Arguments")),
      h("p", { class: "help" }, command ? `The program and its arguments, as in a terminal. Quotes keep the words of one together.${wanted.terminal ? " Leave it empty for a shell." : ""}` : "Given to the app after its own. Most need none."),
      input, runs);
    drawRuns();
    if (focus) input.focus();
  };
  let turn = 0;
  let refused = false;
  const comes = h("div", { role: "status" });
  const drawGets = async () => {
    const mine = ++turn;
    const name = wanted.app;
    const scope = name === undefined ? { kind: "project" } : scopeOfApp(name);
    const given = onceFlags();
    try {
      const seen = name === undefined && !given.length ? view : await call("effective", { project, app: name, once: given });
      if (mine !== turn) return;
      gets.replaceChildren(h("h2", { class: "section-title" }, "What it gets"), drawSums(seen, scope));
      const { refused: stopped = [], notes = [], grants = [] } = seen.once ?? {};
      refused = stopped.length > 0;
      const why = {
        net: { none: "It has no network, so there is no address to learn.", shared: "Nothing filters its network, so no address is refused and there is none to learn." }[networkMode(seen.network)],
        proc: { ask: "It asks you before a new program runs, so what it runs is learned from your answers." }[seen.proc.mode],
      };
      if (!same(why, unlearnt)) { unlearnt = why; drawLearn(); }
      say(comes, ...[
        refused && h("div", { class: "notice bad" }, h("p", {}, "It would not start with this:"), h("ul", {}, stopped.map((line) => h("li", {}, coded(line))))),
        notes.length > 0 && h("div", { class: "notice waits" }, h("ul", {}, notes.map((line) => h("li", {}, coded(line))))),
        grants.length > 0 && h("div", { class: "notice" }, h("h3", {}, "What this gives it, for this launch"), drawGrants(grants)),
      ].filter(Boolean));
      drawRuns();
    } catch (e) {
      if (mine !== turn) return;
      refused = false;
      comes.replaceChildren();
      gets.replaceChildren(unread(e.message));
      drawRuns();
    }
  };
  const pick = (name) => { choose(name); drawWhat(); drawLine(); drawLearn(); drawGets(); };
  let typing;
  const clears = h("div", { class: "row whole" }, h("button", { class: "button", type: "button", onclick: () => { wanted.once = {}; drawAllOnce(); drawRuns(); drawGets(); $("input, select", once).focus(); } }, "Clear all of it"));
  const change = (flag, value) => {
    wanted.once[flag] = value;
    clears.hidden = !onceFlags().length;
    drawRuns();
    clearTimeout(typing);
    typing = setTimeout(drawGets, 300);
  };
  const drawOnce = ({ flag, label, help, placeholder, of, many, text }) => {
    const id = freshId();
    const held = wanted.once[flag];
    const field = of && catalogue.types[of[0]].fields.find(({ key }) => key === of[1]);
    const input = many
      ? wordList({ label, help, placeholder, ordered: false }, id, () => wanted.once[flag], (list) => change(flag, list))
      : field
        ? h("select", { id, onchange: (e) => change(flag, e.target.value) },
          [["", "As the settings say"], ...(field.options?.map((option) => [option.value, option.label]) ?? [["true", "On"], ["false", "Off"]])]
            .map(([value, says]) => h("option", { value, selected: value === (held ?? "") }, says)))
        : h(text ? "textarea" : "input", { id, class: "mono", spellcheck: "false", rows: text ? 4 : null, placeholder, value: held ?? "", "aria-describedby": help ? `${id}-help` : null, oninput: (e) => change(flag, e.target.value.trim()) });
    return h("div", { class: `field${text ? " whole" : ""}` }, h("div", { class: "field-head" }, h("label", { for: id }, label)), input, help && h("p", { class: "hint", id: `${id}-help` }, help));
  };
  const once = h("div", { class: "fields duo" });
  const record = h("div", { class: "field" });
  const drawRecord = () => {
    record.replaceChildren(
      h("label", { class: "switch" }, h("input", { type: "checkbox", role: "switch", checked: records(), disabled: Boolean(learns()), onchange: (e) => { wanted.observe = e.target.checked; drawRuns(); } }), "Record the programs it starts and the project files it writes"),
      h("p", { class: "hint" }, learns() ? "Not while it learns what the app needs: it keeps the rules that come of it instead." : "They show under its activity, but for a program too short to be seen. It cannot be turned on once the session runs."));
  };
  const drawAllOnce = () => {
    clears.hidden = !onceFlags().length;
    once.replaceChildren(...ONCE.map(drawOnce), clears);
  };
  const learn = h("div", {});
  const drawLearn = () => {
    const pickOf = (name, label, choices) => {
      const id = freshId();
      return h("div", { class: "field" }, h("div", { class: "field-head" }, h("label", { for: id }, label)),
        h("select", { id, onchange: (e) => { wanted.learn[name] = e.target.value; drawLearn(); drawRuns(); $(`[data-learns="${name}"]`, learn)?.focus(); }, "data-learns": name },
          choices.map(([value, says]) => h("option", { value, selected: value === wanted.learn[name] }, says))));
    };
    drawRecord();
    const open = $("details", learn)?.open || Boolean(learns());
    learn.replaceChildren(wanted.app === undefined || !wanted.terminal ? "" : h("details", { class: "more", open },
      h("summary", {}, "Learn what this app needs"),
      h("p", { class: "help" }, "It runs with the settings it has, and nothing more is opened. Once it ends, its terminal shows the rules that come of what it did."),
      h("div", { class: "fields duo" },
        Object.entries(LEARNT).map(([what, { label, widths }]) => unlearnt[what]
          ? h("div", { class: "field" }, h("div", { class: "field-head" }, h("span", { class: "name" }, label)), h("p", { class: "help" }, unlearnt[what]))
          : pickOf(what, label, [["", "Not learned"], ...Object.entries(widths)])),
        learns() && pickOf("keep", "The rules", Object.entries(KEPT).map(([value, [says]]) => [value, says])),
        learns()?.proc && wanted.learn.keep !== "nowhere" && h("p", { class: "hint whole" }, "Rules for programs decide only when the app asks before a new one runs: they are added with that setting."))));
  };
  const drawWhat = () => {
    const held = apps.find(({ name }) => name === wanted.app);
    const kind = (label, on, name) => h("button", { type: "button", "aria-pressed": String(on), onclick: () => { pick(name); $(`[aria-pressed="true"]`, what).focus(); } }, label);
    what.replaceChildren(
      h("div", { class: "row" },
        h("div", { class: "segments", role: "group", "aria-label": "What to start" }, kind("A command", !held, undefined), kind("An app", Boolean(held), wanted.app ?? (apps.find(({ cmd }) => cmd) ?? apps[0]).name)),
        held && h("select", { "aria-label": "App", onchange: (e) => pick(e.target.value) }, apps.map(({ name }) => h("option", { value: name, selected: name === held.name }, name)))),
      !held ? "" : h("p", { class: "hint" }, held.cmd ? ["Its command: ", h("code", {}, held.cmd)] : ["It has no command to start. ", h("a", { href: linkTo(scopeOfApp(held.name), "command") }, "Give it one")]));
  };
  const submit = async (e) => {
    e.preventDefault();
    const { words } = asked();
    go.disabled = true;
    failed.replaceChildren();
    try {
      const { id, terminal } = await call("start", { project, app: wanted.app ?? null, words, observe: records(), terminal: wanted.terminal ? SIZE : null, once: onceFlags(), learn: learns() });
      if (terminal) { location.hash = `#/terminal/${terminal}`; return listen(); }
      begun = id;
      await drawPage();
    } catch (error) {
      go.disabled = false;
      failed.replaceChildren(unread(error.message));
    }
  };
  const drawWhere = () => {
    const place = (label, on) => h("button", { type: "button", "aria-pressed": String(wanted.terminal === on), onclick: () => { wanted.terminal = on; drawWhere(); drawLine(); drawLearn(); $(`[aria-pressed="true"]`, where).focus(); } }, label);
    where.replaceChildren(
      h("div", { class: "segments", role: "group", "aria-label": "Where to run it" }, place("In a terminal here", true), place("In the background", false)),
      h("p", { class: "hint" }, wanted.terminal
        ? "For an agent, a shell, or anything that draws or asks questions. It goes on when you leave the page, and ends when the console stops."
        : "For what needs nobody. It has no terminal, and goes on when the console stops."));
  };
  if (apps.length) drawWhat();
  drawWhere();
  drawLine();
  drawLearn();
  drawAllOnce();
  drawGets();
  return [
    h("h1", {}, "Start a session"),
    h("p", { class: "lead" }, "In the folder of this project, with what its settings give it."),
    overview.trust && overview.trust !== "trusted" && h("div", { class: "notice waits" },
      h("p", {}, stops ? "This project's settings changed since you approved them: nothing starts until you approve them again." : "This project's settings wait for your approval: until then a session starts without most of what they ask for."),
      h("a", { class: "button", href: "#/trust" }, "Review them")),
    h("div", { class: "two" },
      h("form", { onsubmit: submit },
        h("div", { class: "fields" },
          apps.length > 0 && what, where, line,
          record,
          h("div", {},
            h("details", { class: "more", open: onceFlags().length > 0 },
              h("summary", {}, "Change something for this launch only"),
              h("p", { class: "help" }, "It is laid over the settings, and nothing is saved."),
              once),
            learn, comes)),
        h("div", { class: "row section-title" }, go),
        failed),
      gets),
  ];
}

/** How a launch goes, until its session runs or it is known why there is none. */
function drawLaunch(launch) {
  const { id } = launch;
  const box = lineBox("What starting it says", () => true, "Nothing yet. What is set up for it shows here.");
  const title = h("h1", {});
  const tally = h("div", { class: "tally" });
  const state = h("div", { class: "state", role: "status" });
  const next = h("div", {});
  let lost;
  let drew;

  const leave = async () => {
    try {
      await leaveRun(id, "#/start");
    } catch (e) {
      lost = e.message;
      box.tell();
    }
  };
  const cancel = async (e) => {
    const button = e.target;
    button.disabled = true;
    try {
      await call("interrupt", { id });
    } catch (error) {
      button.disabled = false;
      lost = error.message;
      box.tell();
    }
  };
  const over = (kind, words, label, ...rest) => h("div", { class: `notice ${kind}` }, words.map((line) => h("p", {}, line)), rest, h("button", { class: "button", type: "button", onclick: leave }, label));
  const NEXT = {
    starting: () => h("div", { class: "row" }, h("button", { class: "button", type: "button", onclick: cancel }, "Cancel it"), h("p", { class: "hint" }, "It goes on without this page, and shows under ", h("a", { href: "#/sessions" }, "Sessions"), " once it runs.")),
    cancelled: () => over("", ["Nothing runs. What was installed for it before that is kept for the next start."], "Change it"),
    running: () => h("div", { class: "notice waits" }, h("p", {}, "It runs, with a warning to read first."), launch.warned.map((warning) => h("p", { class: "help" }, coded(warning))), h("div", { class: "row" }, h("button", { class: "button", type: "button", onclick: () => openLaunched(launch) }, "Read what it prints"), h("button", { class: "button", type: "button", onclick: leave }, "Start another"))),
    failed: ({ why }) => over("bad", [`What it said tells why (${why}).`], "Change it"),
    unlisted: ({ pid }) => over("bad", [["It runs, and could not be recorded, so it is not listed under Sessions. Its process is ", h("code", {}, String(pid)), "."]], "Start another"),
    over: ({ pid, printed, cut }) => {
      const text = h("div", { class: "diff journal printed", role: "group", "aria-label": "What it printed", tabindex: 0 });
      const writer = lineWriter(text);
      if (cut) writer.skip();
      writer.write(printed ?? "");
      return over("", [], "Start another",
        text.children.length > 0 ? text : h("p", { class: "help" }, "It printed nothing."),
        h("p", { class: "help" }, "A program that waits for a terminal ends at once without one. ", h("code", {}, `sbx session logs ${pid}`), " still reads what it printed."));
    },
  };
  box.tell = () => {
    const { came, age } = launch;
    title.textContent = { starting: "Starting the session", failed: "The session did not start", cancelled: "The start was cancelled", running: "The session runs", over: "The session started, and is over" }[came.state] ?? "The session is not listed";
    tally.replaceChildren(box.count(), came.state === "starting" ? h("p", { class: "hint" }, `For ${span(age)}. A first start fetches what the sandbox is made of, which can take minutes.`) : "");
    say(state, unread(lost));
    if (drew === came.state) return;
    drew = came.state;
    next.replaceChildren(NEXT[drew](came));
    box.el.classList.toggle("short", drew !== "starting");
    // What the session printed matters more by then than what starting it said.
    if (drew === "over") box.el.before(next);
  };

  followRun("starting", id, box, (now) => {
    launch = now;
    lost = undefined;
    // What was set aside on the way is said here and nowhere else, so it is not passed by.
    if (launch.came.state === "running" && !launch.warned.length) { openLaunched(launch); return true; }
    box.tell();
    return launch.came.state !== "starting";
  }, (why) => { lost = why; box.tell(); });

  return h("section", { class: "activity" },
    title,
    h("p", { class: "lead" }, launch.of.app && "The app ", h("code", {}, launch.what), " in ", h("code", {}, launch.project)),
    box.el, tally, state, next);
}

// ---------------------------------------------------------------- asking before anything starts

/** What was last asked, kept so that a question is changed and not typed again. */
const asked = { app: undefined, about: "site", site: "", method: "GET", file: "", program: "", callers: "", reference: "" };

/**
 * The last question of a `kind`, and what comes of it in `box`: `waits` says what is waited for,
 * `draw` is given what was told, and `fits` says whether the answer is still about what is on screen.
 */
function asker(kind, waits, draw, fits = () => true) {
  const box = h("div", { class: "answer", role: "status" });
  let last;
  let turn = 0;
  const show = () => {
    if (last?.asking) return;
    const answer = last?.answer;
    box.replaceChildren(...(answer && fits(answer.of) ? [
      unread(answer.unread),
      answer.told && draw(answer.told, answer.of.asked),
      answer.told && answer.said.length > 0 && h("div", { class: "notice waits" }, answer.said.map((line) => h("p", {}, coded(line)))),
      answer.age >= 60 && h("p", { class: "hint" }, `Asked ${ago(answer.age)}.`),
    ] : []).flat().filter(Boolean));
  };
  const take = (now) => {
    const waited = last?.asking;
    last = now;
    if (!now.asking) show();
    else if (!waited) {
      const stop = h("button", { class: "quiet", type: "button", onclick: () => { stop.disabled = true; call("unask", { kind }).catch((e) => toast(e.message)); } }, "Stop");
      box.replaceChildren(h("div", { class: "row" }, h("p", { class: "hint" }, waits), stop));
    }
    return !now.asking;
  };
  const follow = () => {
    const mine = ++turn;
    keepAsking("asked", box, () => ({ kind }), (now) => mine !== turn || take(now), (why) => { if (mine === turn) box.replaceChildren(unread(why)); }, 10);
  };
  return {
    box, show,
    /** Ask `of`, in the place of what was asked before. */
    async ask(of) {
      last = undefined;
      try {
        await call("ask", { project, of });
        take({ asking: true });
        follow();
      } catch (e) {
        turn += 1;
        box.replaceChildren(unread(e.message));
      }
    },
    /** Take up the last question where it is, on a page that opens: what follows it, once `box` is
     * in the page, when its answer has not come. */
    async resume() {
      return take(await call("asked", { kind })) ? undefined : follow;
    },
    /** Wait for nothing more. */
    drop() {
      turn += 1;
      if (last?.asking) call("unask", { kind }).catch(() => {});
    },
  };
}

/** Where a page of settings leads to have what it sets checked. */
function leadToChecks(section) {
  const leads = {
    network: ["site", "To ask whether an address would be let through, go to "],
    files: ["file", "To ask whether a file is open to the sandbox, go to "],
    programs: ["program", "To ask whether a program may run, go to "],
    credentials: ["credentials", "To see whether they are found, go to "],
  }[section];
  if (!leads || ["bundle", "group"].includes(route.scope.kind)) return null;
  const app = ["app", "here"].includes(route.scope.kind) ? `/${enc(route.scope.name)}` : "";
  return h("p", { class: "hint" }, leads[1], h("a", { href: `#/checks/${leads[0]}${app}` }, "Checks"), ".");
}

/** What each verdict of `sbx test` comes to, by the word that begins its line. */
const ANSWERS = {
  "ALLOWED": ["let", "It is allowed"],
  "SPLICED": ["let", "It is allowed, and not looked into"],
  "OPEN": ["let", "No rule closes it"],
  "READ-ONLY": ["asked", "It can be read, and not written"],
  "WOULD ASK": ["asked", "It waits for your answer"],
  "PARKED": ["asked", "It waits for your answer"],
  "DENIED": ["refused", "It is refused"],
  "NOT SPLICED": ["refused", "It gets no raw connection"],
};

function drawVerdictOf(lines) {
  let headline;
  const drawn = lines.map((line) => {
    const word = Object.keys(ANSWERS).find((word) => new RegExp(`^\\s*${word}\\s`).test(line));
    if (!word) return h("div", {}, line);
    const [tone, says] = ANSWERS[word];
    headline = h("h3", { class: "says", "data-tone": tone }, says);
    const at = line.indexOf(word);
    return h("div", { "data-tone": tone }, line.slice(0, at), h("b", {}, word), line.slice(at + word.length));
  });
  // Where nothing is decided of programs, there is no verdict to begin a line with.
  if (!headline && lines.some((line) => /^proc[^:]*: (off|observe) /.test(line))) headline = h("h3", { class: "says", "data-tone": "let" }, "It runs");
  return [headline, h("div", { class: "diff journal printed", role: "group", "aria-label": "What sbx answers", tabindex: 0 }, drawn)];
}

/** Where a credential goes. */
function goesTo({ kind, scope, to }) {
  const [, task] = /^task (.*)$/s.exec(scope ?? "") ?? [];
  if (kind === "wire") return `added to the requests to ${to}${task ? `, for the task ${task}` : ""}`;
  if (kind === "task-env") return `given to the task ${task}`;
  if (kind === "broker") return `used by the ${scope}`;
  if (kind === "registry") return "for the registry of the base image";
  return "";
}

function drawCredentials({ credentials }) {
  if (!credentials.length) return h("p", { class: "help" }, "No credential is declared here.");
  const found = credentials.filter(({ ok }) => ok).length;
  const costs = ({ kind, optional, scope }) => (kind === "reference" ? "" : optional ? "It is optional: a session goes on, and its destination is refused." : scope?.startsWith("task ") ? "The task stops without it." : "A session does not start without it.");
  return [
    credentials.length > 1 && h("p", { class: "help" }, `${found} of ${credentials.length} found.`),
    h("ul", { class: "grants" }, credentials.map((held) => h("li", { class: held.ok ? "good" : held.optional ? "notable" : "high" },
      h("span", { class: "risk" }, held.ok ? "Found" : "Not found"),
      h("span", { class: "what" }, h("code", {}, held.name)),
      goesTo(held) && h("small", {}, goesTo(held)),
      h("small", {}, held.ok ? `from ${held.source}` : coded(held.error)),
      !held.ok && costs(held) && h("small", {}, costs(held))))),
  ];
}

function drawMachine({ checks, ok, remediation }) {
  const words = { ok: ["good", "Good"], warn: ["notable", "Look at it"], fail: ["high", "Fix it"] };
  return [
    h("h3", { class: "says", "data-tone": ok ? "let" : "refused" }, ok ? "This machine can run a sandbox" : "This machine cannot run a sandbox yet"),
    !ok && h("div", { class: "notice bad" }, h("p", {}, "What to do:"), h("ul", {}, remediation.map((line) => h("li", {}, coded(line))))),
    h("ul", { class: "grants" }, checks.map(({ name, status, detail, notes }) => h("li", { class: words[status][0] },
      h("span", { class: "risk" }, words[status][1]),
      h("span", { class: "what" }, h("b", {}, name)),
      detail && h("small", {}, coded(detail)),
      notes.map((note) => h("small", { class: "note" }, coded(note)))))),
  ];
}

const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

async function drawChecks() {
  const { apps } = await call("effective", { project });
  if (route.about) {
    asked.app = route.app;
    if (["site", "file", "program"].includes(route.about)) asked.about = route.about;
    // Once: what the person types there since is theirs.
    if (route.what) asked[asked.about] = route.what;
    route.what = undefined;
  }
  if (!apps.some(({ name }) => name === asked.app)) asked.app = undefined;

  const same = (of) => of.project === project && (of.asked.app ?? undefined) === asked.app;
  const access = asker("access", "Asking…", drawVerdictOf, (of) => same(of) && of.asked.what === asked.about);
  const credentials = asker("credentials", "Looking for them. One kept in a vault may ask you to unlock it, outside this page.", drawCredentials, same);
  const machine = asker("machine", "Checking…", drawMachine);

  const form = h("div", {});
  const segment = (label, about) => h("button", { type: "button", "aria-pressed": String(asked.about === about), onclick: () => { asked.about = about; drawForm(); access.show(); $(`[aria-pressed="true"]`, form).focus(); } }, label);
  const drawForm = () => {
    const fields = {
      site: () => [
        typed(asked, "site", "Address", ["With no scheme, https is meant. ", h("code", {}, "tcp://host:port"), " asks for a raw connection."], { placeholder: "https://api.github.com/user" }),
        h("div", { class: "field" }, h("div", { class: "field-head" }, h("span", { class: "name" }, "Method")),
          h("select", { "aria-label": "Method", onchange: (e) => { asked.method = e.target.value; } }, METHODS.map((name) => h("option", { value: name, selected: name === asked.method }, name)))),
      ],
      file: () => [typed(asked, "file", "File or folder", "Its path from the folder of the project, or in full. It need not exist.", { placeholder: "secrets/token" })],
      program: () => [
        typed(asked, "program", "Program", "Its name, or its full path in the sandbox. For a script, the answer is about its own file: ask about the program that reads it too.", { placeholder: "curl" }),
        typed(asked, "callers", "Started by", "The programs that lead to it, the first one first, with a space between them. It counts only where your rules depend on who starts a program.", { placeholder: "/bin/sh" }),
      ],
    }[asked.about]();
    form.replaceChildren(
      h("div", { class: "segments choice", role: "group", "aria-label": "What to ask about" }, segment("An address", "site"), segment("A file", "file"), segment("A program", "program")),
      h("form", { class: "fields", onsubmit: (e) => {
        e.preventDefault();
        const app = asked.app ?? null;
        access.ask({
          site: () => ({ what: "site", app, method: asked.method, url: asked.site.trim() }),
          file: () => ({ what: "file", app, path: asked.file }),
          program: () => ({ what: "program", app, program: asked.program.trim(), callers: wordsOf(asked.callers).words }),
        }[asked.about]());
      } }, fields, h("div", { class: "row" }, h("button", { class: "button primary" }, "Ask"))));
  };
  drawForm();
  const under = await Promise.all([access, credentials, machine].map((each) => each.resume()));
  setTimeout(() => under.forEach((follow) => follow?.()));

  const lookFor = (reference) => credentials.ask({ what: "credentials", app: asked.app ?? null, reference });
  return [
    h("h1", {}, "Checks"),
    h("p", { class: "lead" }, "What a sandbox would allow, and whether what it needs is there. No session is started."),
    [...drafts.values()].some((draft) => draft.touched) && h("div", { class: "notice waits" }, h("p", {}, "The answers are about the files as they are saved. What you changed and did not save does not count.")),
    apps.length > 0 && h("div", { class: "field section-title" },
      h("div", { class: "field-head" }, h("span", { class: "name" }, "With the settings of")),
      h("select", { "aria-label": "With the settings of", onchange: (e) => { asked.app = e.target.value || undefined; access.show(); credentials.show(); } },
        h("option", { value: "", selected: asked.app === undefined }, "This project"),
        apps.map(({ name }) => h("option", { value: name, selected: name === asked.app }, `The app ${name}`)))),
    h("div", { class: "two" },
      h("div", {}, h("h2", { class: "section-title" }, "Would it be allowed?"), form, access.box),
      h("div", {},
        h("h2", { class: "section-title", id: "check-credentials" }, "Credentials"),
        h("p", { class: "help" }, "Whether each one is found where the settings say it is. It is read on this machine, as at the start of a session: a vault can ask to be unlocked. Its value is neither shown nor kept."),
        h("div", { class: "row" }, h("button", { class: "button", type: "button", onclick: () => lookFor(null) }, "Look for all of them")),
        h("form", { class: "fields", onsubmit: (e) => { e.preventDefault(); lookFor(asked.reference.trim()); } },
          typed(asked, "reference", "Or try one reference", "Before you write it in the settings. Enter where the credential is, never the credential.", { placeholder: "env://GITHUB_TOKEN" }),
          h("div", { class: "row" }, h("button", { class: "button" }, "Try it"))),
        credentials.box,
        h("h2", { class: "section-title" }, "This machine"),
        h("p", { class: "help" }, "Whether it has what sbx needs to run a sandbox."),
        h("div", { class: "row" }, h("button", { class: "button", type: "button", onclick: () => machine.ask({ what: "machine" }) }, "Check this machine")),
        machine.box)),
  ];
}

/** Look a tool up among the nix packages, and put the one chosen in the packages `slot` holds. */
function findTool(slot) {
  const input = h("input", { type: "search", "aria-label": "Name of the tool", placeholder: "Name of the tool, for example ripgrep", spellcheck: "false", autocapitalize: "off" });
  const search = (word) => tools.ask({ what: "tool", word });
  const names = (found) => h("div", { class: "results" }, found.map(({ name, summary }) => h("button", { type: "button", onclick: () => { input.value = name; search(name); } }, h("span", { class: "mono" }, name), h("small", {}, summary))));
  const drawPackage = ({ name, versions, unread: why }, summary, system) => {
    if (why) return [unread(`The versions of ${name} could not be read: ${why}`), h("button", { class: "button", type: "button", onclick: () => search(name) }, "Try again")];
    if (!versions.length) return h("p", {}, h("code", {}, name), ` has no version built for this machine (${system}).`);
    const source = `nix:${versions[0].attr}`;
    const held = slot.get()?.[name];
    const pin = h("code", {});
    const choose = (version) => { pin.textContent = `"nix:${name}" = "${version}"`; };
    choose(versions[0].version);
    return [
      h("div", {}, h("h2", {}, name), summary && h("p", { class: "help" }, summary)),
      held === source
        ? h("p", {}, "It is in the packages already.")
        : [h("div", { class: "row" },
          h("button", { class: "button primary", type: "button", onclick: () => {
            slot.set({ ...(slot.get() ?? {}), [name]: source });
            box.close();
            drawPage();
            toast(`${name} is added. Save to keep it.`);
          } }, held === undefined ? "Add to the packages" : "Use it instead"),
          held !== undefined && h("p", { class: "hint" }, "That name stands for ", h("code", {}, String(held)), " now.")),
        h("p", { class: "hint" }, "The version you get is the one of the nixpkgs source in use. Adding it accepts its licence, free or not.")],
      h("details", { class: "more" }, h("summary", {}, "To have one version exactly"),
        h("div", { class: "row" }, h("select", { "aria-label": "Version", onchange: (e) => choose(e.target.value) }, versions.map(({ version }) => h("option", { value: version }, version)))),
        h("p", { class: "hint" }, "Write this line under ", h("code", {}, "[tools]"), " in the ", h("code", {}, "mise.toml"), " of the project, in place of a package here:"),
        h("p", {}, pin)),
    ];
  };
  const tools = asker("tools", "Asking nixhub…", ({ matches, exact, system }) => {
    if (!matches.length) return h("div", { class: "ask" }, h("p", {}, "Nothing by that name."));
    const named = exact && matches.find(({ name }) => name === exact.name);
    const others = matches.filter((found) => found !== named);
    return [
      exact && h("div", { class: "ask" }, drawPackage(exact, named?.summary, system)),
      exact && others.length > 0 ? h("details", { class: "more others" }, h("summary", {}, `${count(others.length, "other")} by that name`), names(others)) : names(others),
    ];
  });
  const box = h("dialog", { class: "finder-box tools-box", "aria-label": "Find a tool", onclose: () => { tools.drop(); box.remove(); }, onclick: (e) => { if (e.target === box) box.close(); } },
    h("form", { onsubmit: (e) => { e.preventDefault(); search(input.value.trim()); } }, input, h("button", { class: "button" }, "Search")),
    tools.box,
    h("p", { class: "hint" }, "The name is sent to nixhub, an index of the nix packages, when you press Search."));
  document.body.append(box);
  box.showModal();
}

/** The kinds of files that are looked for, by the word the console has for each. */
const EXPOSED = {
  environment: ["Environment files", "They often hold the passwords and keys a program starts with."],
  keys: ["Keys and certificates", "A certificate alone is no secret: untick the ones the work needs."],
  tools: ["Credentials of tools", "A tool that reads its own in the sandbox no longer gets it: npm does with .npmrc."],
};

/** Look through the project for files that usually hold credentials, and add the entries that close
 * the ones the person keeps ticked to the list of `slot`, in `draft`. `app` is the one it is for. */
async function findExposed(draft, slot, app) {
  const id = freshId();
  const { button, fill, close, open } = laterDialog(id, [h("h2", { id }, "Files to close")]);
  const ends = (...buttons) => h("div", { class: "row" }, close(), buttons);
  const ask = async (what, more) => {
    await draft.settle();
    return call(what, { project, target: draft.target, base: draft.file.base, text: draft.outcome?.text ?? draft.file.text, app: app ?? null, ...more });
  };
  fill(h("p", { class: "help" }, "Looking through the project…"), ends());
  open();

  let said;
  try {
    said = await ask("exposed");
  } catch (e) {
    fill(unread(e.message), ends());
    return;
  }
  const { sets, left, already, unnamed, unread: closed, cut, passed_over: over } = said;
  const chosen = new Set(sets.flatMap(({ entries }) => entries.map(({ entry }) => entry)));
  const put = () => {
    slot.set([...[slot.get() ?? []].flat(), ...chosen]);
    drawPage();
    toast(`${count(chosen.size, "entry", "entries")} added. Save to keep ${chosen.size === 1 ? "it" : "them"}.`);
  };
  const list = () => {
    const status = h("div", { role: "status" });
    const add = async () => {
      let tried;
      try {
        tried = await ask("shielded", { chosen: [...chosen] });
      } catch (e) {
        status.replaceChildren(unread(e.message));
        return false;
      }
      if (tried.refused) {
        status.replaceChildren(unread(`No sandbox would start with all of these: ${tried.refused}`));
        return false;
      }
      if (!tried.warnings.length) return put();
      fill(told("What a launch will say of them", tried.warnings.map(coded)), ends(button("Back", () => { list(); return false; }), button("Add them", put, true)));
      return false;
    };
    const go = button("Add to the unreadable files", add, true);
    const line = ({ entry, files, more }) => h("li", {}, h("label", {},
      h("input", { type: "checkbox", checked: chosen.has(entry), onchange: (e) => { chosen[e.target.checked ? "add" : "delete"](entry); status.replaceChildren(); go.disabled = !chosen.size; } }),
      h("span", {}, h("code", {}, entry), (files.length > 1 || files[0] !== entry) && h("small", {}, `Closes ${fewOf({ names: files, more })}`))));
    fill(
      sets.length > 0
        ? h("p", {}, "The sandbox sees the names of these files and cannot open them. Untick what it needs to read.")
        : !left.names.length && !unnamed.names.length && h("p", {}, already ? "Every file of these kinds that was found is closed already." : "No environment file, key or credential was found."),
      sets.map(({ kind, entries }) => h("section", {}, h("h3", {}, EXPOSED[kind][0]), h("p", { class: "help" }, EXPOSED[kind][1]), h("ul", { class: "ticks" }, entries.map(line)))),
      left.names.length > 0 && h("div", { class: "notice" }, h("p", {}, `Still open: ${fewOf(left)}. That is more than a sandbox can close file by file. Close whole folders instead, in `, h("b", {}, "Unreadable"), ": one entry each.")),
      unnamed.names.length > 0 && h("div", { class: "notice" }, h("p", {}, `No entry can name ${fewOf(unnamed)}. Rename what holds a wildcard, or close its folder.`)),
      cut && h("div", { class: "notice" }, h("p", {}, "The project holds more files than are looked through: the deepest folders were left out.")),
      closed > 0 && h("div", { class: "notice" }, h("p", {}, `${count(closed, "folder")} could not be read.`)),
      already > 0 && (sets.length > 0 || left.names.length > 0 || unnamed.names.length > 0) && h("p", { class: "help" }, `${already === 1 ? "1 other file of these kinds is" : `${already} other files of these kinds are`} closed already.`),
      h("p", { class: "help" }, "The files are closed when a sandbox starts. One that comes up later is not, or only at the next start if its folder is listed here. ", h("b", {}, "Unreadable by content"), " closes one wherever it is, by what it holds. ", `Not looked through: ${over.join(", ")}.`),
      status,
      ends(sets.length > 0 && go),
    );
  };
  list();
}

// ---------------------------------------------------------------- upgrading

/** What was last chosen to be upgraded. */
const chosen = { target: "all", app: undefined };

async function drawUpgrade() {
  const { run } = await call("rolling", {});
  if (!run) return drawUpgradeForm();
  // One that has ended does not stand in the way of an app the person comes for.
  const another = route.app !== undefined && route.app !== run.of.app;
  return run.came.state !== "under way" && another ? drawUpgradeForm() : drawRoll(run);
}

/** Run the upgrade `of` in the project `at`, and turn the page to how it goes. */
const upgrade = (at, of) => turnTo("#/upgrade", call("roll", { project: at, ...of }));

async function drawUpgradeForm() {
  const { targets, apps } = await call("upgrades", { project });
  if (route.app !== undefined) chosen.app = route.app;
  if (!apps.some(({ name }) => name === chosen.app)) chosen.app = undefined;

  const whose = h("div", { class: "field" });
  const which = h("div", { class: "field" });
  const runs = h("div", {});
  const failed = h("div", { role: "status" });
  const go = h("button", { class: "button primary" }, "Upgrade");
  const check = h("button", { class: "button", type: "button", onclick: () => submit(true) }, "Check what would move");

  const drawRuns = () => {
    const app = apps.find(({ name }) => name === chosen.app);
    const target = targets.find(({ name }) => name === chosen.target);
    const refused = app?.refused[target.name];
    go.disabled = Boolean(refused);
    check.disabled = Boolean(refused || target.uncheckable);
    const words = ["sbx", "upgrade", target.name, ...(app ? ["--app", app.name] : [])];
    runs.replaceChildren(...[
      (!app || target.name !== "all") && h("p", { class: "hint" }, coded(`${target.about[0].toUpperCase()}${target.about.slice(1)}.`)),
      (refused || target.uncheckable) && h("p", { class: "hint" }, coded(refused ?? `It cannot be checked: ${target.uncheckable}`)),
      !refused && app?.installs && ["all", "provision"].includes(target.name) && h("p", { class: "hint" }, "Its install step runs again even when nothing moved, which downloads the app again."),
      !refused && h("p", { class: "hint" }, "Runs ", h("code", {}, words.map(quoted).join(" "))),
    ].filter(Boolean));
  };
  const drawWhich = () => {
    const app = apps.find(({ name }) => name === chosen.app);
    if (app?.refused[chosen.target]) chosen.target = "all";
    const id = freshId();
    which.replaceChildren(
      h("div", { class: "field-head" }, h("label", { for: id }, "What to upgrade")),
      h("select", { id, onchange: (e) => { chosen.target = e.target.value; drawRuns(); } }, targets.map(({ name }) =>
        h("option", { value: name, selected: name === chosen.target, disabled: name !== "all" && Boolean(app?.refused[name]) }, name === "all" ? "Everything" : name))),
      runs);
    drawRuns();
  };
  const pick = (name) => { chosen.app = name; drawWhose(); drawWhich(); };
  const drawWhose = () => {
    const kind = (label, on, name) => h("button", { type: "button", "aria-pressed": String(on), onclick: () => { pick(name); $(`[aria-pressed="true"]`, whose).focus(); } }, label);
    const app = chosen.app;
    whose.replaceChildren(h("div", { class: "row" },
      h("div", { class: "segments", role: "group", "aria-label": "Whose versions" }, kind("The project and its apps", !app, undefined), kind("One app", Boolean(app), app ?? (apps.find(({ refused }) => !refused.all) ?? apps[0]).name)),
      app && h("select", { "aria-label": "App", onchange: (e) => pick(e.target.value) }, apps.map(({ name }) => h("option", { value: name, selected: name === app }, name)))));
  };
  const submit = async (checks) => {
    go.disabled = check.disabled = true;
    failed.replaceChildren();
    try {
      await upgrade(project, { target: chosen.target, app: chosen.app ?? null, check: checks });
    } catch (error) {
      drawRuns();
      failed.replaceChildren(unread(error.message));
    }
  };
  if (apps.length) drawWhose();
  drawWhich();
  return [
    h("h1", {}, "Upgrades"),
    h("p", { class: "lead" }, "Versions move only when you upgrade. What this project shares with your others moves for them too."),
    overview.trust && overview.trust !== "trusted" && h("div", { class: "notice waits" },
      h("p", {}, overview.trust === "changed" ? "This project's settings changed since you approved them: what they decide is left as it is until you approve them again." : "This project's settings wait for your approval: until then an upgrade leaves out most of what they ask for."),
      h("a", { class: "button", href: "#/trust" }, "Review them")),
    h("form", { onsubmit: (e) => { e.preventDefault(); submit(false); } },
      h("div", { class: "fields" }, apps.length > 0 && whose, which),
      h("div", { class: "row section-title" }, go, check),
      h("p", { class: "hint" }, "A check installs nothing. Both ask every source again, and GitHub answers a limited number of requests an hour."),
      failed),
    h("p", { class: "hint section-title" }, "sbx itself is upgraded from a terminal, with ", h("code", {}, "sbx upgrade self"), "."),
  ];
}

/** How a command run for the person goes, until they are done with it. `goes` tells, for a way it
 * goes, its title and what follows it; `name` is the call that follows it, and `meanwhile` a line to
 * read while it is under way. */
function drawRun(name, run, goes, meanwhile) {
  const { id, project: at, what } = run;
  const box = lineBox("What it says", () => true, "Nothing yet. What it does shows here as it goes.");
  const title = h("h1", {});
  const tally = h("div", { class: "tally" });
  const state = h("div", { class: "state", role: "status" });
  const next = h("div", {});
  let lost;
  let drew;

  const attempt = (act) => async (e) => {
    const button = e.currentTarget;
    button.disabled = true;
    try {
      await act();
    } catch (error) {
      lost = error.message;
      box.tell();
    }
    button.disabled = false;
  };
  const parts = {
    button: (label, act, kind = "") => h("button", { class: `button ${kind}`, type: "button", onclick: attempt(act) }, label),
    over: (kind, words, ...buttons) => h("div", { class: `notice ${kind}` },
      words.map((line) => h("p", {}, line)),
      kind && run.warned.map((warning) => h("p", { class: "help" }, coded(warning))),
      h("div", { class: "row" }, buttons)),
    /** What stands under one that is under way, which `stops` says can be ended. */
    going: (stops) => h("div", { class: "row" }, stops && parts.button("Stop it", () => call("interrupt", { id })), h("p", { class: "hint" }, "It goes on without this page.")),
  };
  box.tell = () => {
    const { came, age } = run;
    const [words, follows] = goes(came, run, parts);
    title.textContent = words;
    tally.replaceChildren(box.count(), came.state === "under way" ? h("p", { class: "hint" }, `For ${span(age)}.${meanwhile ? ` ${meanwhile}` : ""}`) : "");
    say(state, unread(lost));
    if (drew === came.state) return;
    drew = came.state;
    next.replaceChildren(follows());
  };

  followRun(name, id, box, (now) => {
    run = now;
    lost = undefined;
    box.tell();
    if (run.came.state === "under way") return false;
    listen();
    return true;
  }, (why) => { lost = why; box.tell(); });

  return h("section", { class: "activity" },
    title,
    h("p", { class: "lead" }, h("code", {}, what), " in ", h("code", {}, at)),
    box.el, tally, state, next);
}

/** How an upgrade goes, or what a check of one finds. */
function drawRoll(roll) {
  const { id, project: at, of } = roll;
  const goes = ({ state: how, code, why }, run, { button, over, going }) => {
    const again = (label, check) => button(label, () => upgrade(at, { ...of, check }), "primary");
    const done = button(of.check ? "Back" : "Done", () => leaveRun(id, "#/upgrade"));
    if (how === "under way") return [of.check ? "Checking what would move" : "Upgrading", () => going(true)];
    if (how === "stopped") return ["Stopped before its end", () => over("", of.check ? [] : ["What had moved by then stays moved, and an install cut short is left unfinished. Upgrade again for the rest."], again(of.check ? "Check again" : "Upgrade again", of.check), done)];
    if (code === 0) return of.check
      ? ["What an upgrade would move", () => over("", ["Nothing was changed. What moves is decided again when you upgrade."], again("Upgrade", false), done)]
      : ["The upgrade is done", () => over(run.warned.length ? "waits" : "", ["The next session you start uses what moved."], done)];
    if (code === 1) return of.check
      ? ["A part could not be checked", () => over("bad", ["What it said tells which, and why."], again("Check again", true), done)]
      : ["A part was not upgraded", () => over("bad", ["What it said tells which, and why. What the others moved stays moved."], again("Upgrade again", false), done)];
    return [of.check ? "Nothing was checked" : "The upgrade did not end as it should", () => over("bad", [`What it said tells why (${why}).`], done)];
  };
  return drawRun("rolling", roll, goes, of.check ? "" : "What is installed inside a sandbox is told once that part has ended.");
}

// ---------------------------------------------------------------- what takes room, and freeing it

/** A size as sbx prints one. */
function size(bytes) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let unit = 0;
  while (bytes >= 1024 && unit < units.length - 1) { bytes /= 1024; unit += 1; }
  return `${unit ? bytes.toFixed(1) : bytes} ${units[unit]}`;
}
/** A size a part of which could not be read is a minimum. */
const sizeRead = (bytes, unreadable) => `${unreadable ? "at least " : ""}${size(bytes)}`;

/** The places of the data directory a person has a word for. */
const PLACES = { "apps/": "Homes of your apps", "projects/": "Your projects", "store/": "Programs all projects share" };
/** What is known of the project of a tree, by the state it was listed in. */
const TREES = { live: "in use", dead: "project gone", markerless: "project unknown", unreadable: "project unknown", unknown: "may be in use" };
/** How many of a list are shown before a person asks for the others. */
const FIRST = 8;

async function drawStorage() {
  const [{ run: moving }, { run }] = await Promise.all([call("moving", {}), call("cleaning", {})]);
  if (moving) return drawMoving(moving);
  if (run) return drawCleaning(run);
  const [place, measured] = await Promise.all([call("storage", {}), call("measured", {})]);
  if (place.moved) return [h("h1", {}, "Storage"), drawAway(place.moved)];
  const { dir, free, volume, image, trim } = place;
  const parts = { whole: h("div", {}), trees: h("div", {}), apps: h("div", {}) };
  const draws = { whole: drawPlaces, trees: drawTrees, apps: drawHomes };
  const known = {};
  const status = h("div", { role: "status" });
  const again = h("button", { class: "button", type: "button", onclick: () => measure(again) });
  let following = false;

  const take = ({ asking: measuring, made }) => {
    for (const [name, now] of Object.entries(made)) {
      const was = known[name];
      if (was && same([was.told, was.unread, was.said], [now.told, now.unread, now.said])) continue;
      known[name] = now;
      parts[name].replaceChildren(...[
        unread(now.unread),
        now.told && draws[name](now.told, place),
        now.told && now.said.length > 0 && h("div", { class: "notice waits" }, now.said.map((line) => h("p", {}, coded(line)))),
      ].flat().filter(Boolean));
    }
    const ages = Object.values(made).map(({ age }) => age);
    again.textContent = measuring ? "Stop measuring" : ages.length ? "Measure again" : "Measure what takes room";
    again.dataset.measuring = measuring ?? "";
    say(status, h("p", { class: "hint" }, measuring
      ? `Measuring ${{ trees: "your projects", apps: "your apps", whole: "everything sbx keeps" }[measuring]}. It goes on without this page.`
      : ages.length ? `Measured ${ago(Math.max(...ages))}.` : "Every file is read for it, which can take minutes when there is a lot."));
    return !measuring;
  };
  const follow = () => {
    if (following) return;
    following = true;
    keepAsking("measured", status, () => ({}), (now) => { following = !take(now); return !following; }, (why) => status.replaceChildren(unread(why)));
  };
  const measure = async (button) => {
    button.disabled = true;
    try {
      await call(button.dataset.measuring ? "unmeasure" : "measure", { project });
    } catch (error) {
      button.disabled = false;
      return status.replaceChildren(unread(error.message));
    }
    // What follows it asks again by itself, and says when it is given no answer.
    await readAgain(async () => take(await call("measured", {})));
    follow();
    button.disabled = false;
  };
  if (!take(measured)) setTimeout(follow);

  return [
    h("h1", {}, "Storage"),
    h("p", { class: "lead" }, "What sbx keeps on this machine for all your projects, and what of it can go."),
    h("div", { class: "two" },
      h("div", {},
        h("dl", { class: "facts wide" },
          h("dt", {}, "Kept in"), h("dd", { class: "mono" }, dir),
          volume && [h("dt", {}, "On the disk"), h("dd", {}, `${size(volume.host_bytes)}, in a volume that can grow to ${size(volume.capacity_bytes)}${volume.compression ? ` (compressed, ${volume.compression})` : ""}`),
            h("dt", {}, "Volume"), h("dd", { class: "mono" }, image)],
          free !== null && [h("dt", {}, "Free"), h("dd", {}, `${size(free)} on that disk`)]),
        unread(place.unread ?? place.read_only),
        trim && h("p", { class: "hint" }, `The volume holds ${size(volume.reclaimable_bytes)} on the disk that nothing in it uses any more. `, h("code", {}, trim), " in a terminal gives it back."),
        h("div", { class: "row section-title" }, again), status,
        parts.whole,
        parts.trees,
        parts.apps),
      h("div", {}, drawSweeps(), drawVolume(place))),
  ];
}

/** Run the verb of `sbx storage` in `of`, and turn the page to how it goes. */
const move = (of) => turnTo("#/storage", call("volume", { project, of }));
/** A button that has the data kept another way, once the person agrees. */
const moves = (label, of, lose, kind) => acts(label, of, lose, kind, move);
const AGAIN = "This console then reads the place the data has left: stop it with Ctrl-C where it runs, and run `sbx web` again.";
const GIVE_UP = { title: "Go back to a plain folder?", yes: "Go back" };

/** What can be done about data that is not where this console reads it, which every page tells. */
function drawAway({ how }) {
  const say = {
    elsewhere: "Nothing is lost, and nothing can be done from here: this console answers from the place it found when it started.",
    detached: "Mount it to go on from where you were. If its file or its disk is gone, sbx can go back to a plain folder, which holds only what was there before.",
    unknown: "Repair what is named above. Going back to a plain folder drops the record of the volume, and leaves what the volume holds.",
  }[how];
  return [
    h("p", { class: "lead" }, say),
    how !== "elsewhere" && h("div", { class: "row end" },
      how === "detached" && moves("Mount the volume", { what: "up" }, undefined, "primary"),
      moves("Go back to a plain folder…", { what: "unuse" }, { ...GIVE_UP, text: ["What the volume holds stays in it, and nothing reads it until sbx is told to use it again.", coded(AGAIN)] })),
  ];
}

/** Have the data kept in the volume of the file `image`: moved into it when the plain folder `holds`
 * some, which would be left behind otherwise. */
async function adopt(image, { dir, holds }) {
  const sure = holds
    ? await ask("Move the data into the volume?", [
      ["Everything in ", h("code", {}, dir), " is copied into the volume and checked, and only then used from there. The folder is set aside beside it and not deleted, so the disk needs room for both."],
      "It can take minutes, during which this page starts nothing.", coded(AGAIN)], "Move it")
    : await ask("Keep the data in the volume?", ["sbx holds nothing yet, so nothing is moved: what your sessions download goes in the volume from now on.", coded(AGAIN)], "Use it");
  if (sure) await move({ what: holds ? "migrate" : "use", image });
}

/** Whether the data is in a volume, and what changes that. */
function drawVolume({ volumes }) {
  const title = h("h2", { class: "section-title" }, "A volume for the data");
  const what = "A volume is one file that holds everything sbx keeps. It is compressed, it grows with what is written in it, and what your projects have in common is stored once.";
  if (!volumes) return [title, h("p", { class: "help" }, "This console reads the folder ", h("code", {}, "SBX_DATA_DIR"), " names, whatever a volume holds.")];
  const { followed, dir, holds, image, exists, blocker } = volumes;
  if (followed) {
    return [title, h("p", { class: "help" }, what),
      h("div", { class: "row" },
        moves("Go back to a plain folder…", { what: "unuse" }, { ...GIVE_UP, text: [
          ["sbx keeps its data in ", h("code", {}, dir), holds ? " again, with what that folder holds already." : " again. It holds nothing: what your sessions need is downloaded again."],
          "The volume stays as it is, with your logins and your projects in it, and nothing reads it until sbx is told to use it again.", coded(AGAIN)] }),
        moves("Detach the volume…", { what: "down" }, { title: "Detach the volume?", yes: "Detach it", text: "Its file can then be copied or moved, or its disk unplugged. Nothing here reads the data until the volume is mounted again, which this page or the next command does." }))];
  }
  const box = h("div", {});
  holding.image ??= image ?? "";
  holding.from ??= exists ? "exists" : "new";
  const segment = (label, from) => h("button", { type: "button", "aria-pressed": String(holding.from === from), onclick: () => { holding.from = from; draw(); $(`[aria-pressed="true"]`, box).focus(); } }, label);
  const file = (help) => typed(holding, "image", "File", help, { placeholder: "/path/to/the/volume.btrfs" });
  const draw = () => box.replaceChildren(
    h("div", { class: "segments choice", role: "group", "aria-label": "Which volume" }, segment("A new one", "new"), segment("One that exists", "exists")),
    holding.from === "new"
      ? actForm([
        file("Its full path. It has to be on a disk that stays plugged in."),
        typed(holding, "size", "It can grow to", "The file takes only what is written in it: 200G, 1T."),
        h("details", { class: "more" }, h("summary", {}, "Less common"), h("div", { class: "fields" },
          typed(holding, "label", "Label", "Names the folder it is mounted on. sbx-storage when it is empty.", { placeholder: "sbx-storage" }),
          h("label", { class: "switch" }, h("input", { type: "checkbox", checked: holding.twice, onchange: (e) => { holding.twice = e.target.checked; } }), "Write its metadata twice: more room, and a damaged block is repaired from its copy"))),
      ], h("button", { class: "button" }, "Create it"), () => ({ what: "create", image: holding.image.trim(), size: holding.size.trim(), label: holding.label.trim() || null, twice: holding.twice }), move)
      : actForm([file("Its full path.")], h("button", { class: "button" }, holds ? "Move the data into it…" : "Use it…"), () => adopt(holding.image.trim(), volumes), () => {}));
  draw();
  return [title, h("p", { class: "help" }, what), blocker && h("div", { class: "notice waits" }, h("p", {}, `This machine cannot mount one: ${blocker}.`)), box];
}

/** What is said of each verb of `sbx storage`: while it runs, once it is done, and when it did not end
 * well. */
const VOLUME = {
  create: { goes: "Creating the volume", done: "The volume is created", then: "It is empty, and sbx does not use it yet.", failed: "The volume was not created" },
  migrate: { goes: "Moving the data into the volume", done: "The data is in the volume", then: "What it said tells where the former folder was set aside. Delete it once you are satisfied.", failed: "The data was not moved", why: "What it said tells why. The former folder is still the one in use." },
  use: { goes: "Taking the volume into use", done: "sbx keeps its data in the volume", failed: "The volume is not used" },
  unuse: { goes: "Going back to the plain folder", done: "sbx keeps its data in the plain folder", failed: "The volume is still used" },
  up: { goes: "Mounting the volume", done: "The volume is mounted", failed: "The volume was not mounted" },
  down: { goes: "Detaching the volume", done: "The volume is detached", failed: "The volume was not detached" },
};

/** How a verb of `sbx storage` goes. */
function drawMoving(moving) {
  const { id, of } = moving;
  const say = VOLUME[of.what];
  const goes = ({ state: how, code, why }, run, { button, over, going }) => {
    const done = button(code === 0 ? "Done" : "Back", async () => {
      if (code === 0 && of.what === "create") holding.from = "exists";
      await leaveRun(id, "#/storage");
    });
    if (how === "under way") return [say.goes, () => going(false)];
    if (code !== 0) return [say.failed, () => over("bad", [`${say.why ?? "What it said tells why."} (${why})`], done)];
    const next = of.what === "create" && button("Have sbx use it…", async () => adopt(of.image, (await call("storage", {})).volumes), "primary");
    return [say.done, () => over(run.warned.length ? "waits" : "", say.then ? [say.then] : [], ...[next, done].filter(Boolean))];
  };
  return drawRun("moving", moving, goes);
}

const ago = (seconds) => (seconds < 60 ? "just now" : `${span(seconds)} ago`);

/** Rows of what each thing takes, next to one another: the longest bar is the largest. */
function drawBars(rows) {
  const most = Math.max(1, ...rows.map(({ bytes }) => bytes));
  return h("ul", { class: "bars" }, rows.map(({ name, about, bytes }) => {
    const bar = h("i", { "aria-hidden": "true" });
    bar.style.setProperty("--part", `${(100 * bytes) / most}%`);
    return h("li", {}, h("span", {}, h("b", {}, name), about && h("small", {}, about)), bar, h("span", { class: "size" }, size(bytes)));
  }));
}

function drawPlaces({ bytes, subtrees, unreadable, shares_storage: shares }, { volume }) {
  const large = subtrees.filter((of) => of.bytes >= bytes / 100);
  const rest = subtrees.filter((of) => !large.includes(of));
  const rows = large.map((of) => ({ name: PLACES[of.label] ?? of.label, about: PLACES[of.label] ? "" : of.purpose, bytes: of.bytes }));
  if (rest.length) rows.push({ name: "Everything else", bytes: rest.reduce((sum, of) => sum + of.bytes, 0) });
  return [
    h("h2", { class: "section-title" }, "What takes room"),
    drawBars(rows),
    h("p", { class: "hint" }, `${sizeRead(bytes, unreadable)} in all.`,
      volume ? " The volume compresses it and stores once what several files share, so it takes less on the disk." : shares !== false && " Files can share what they hold, so it may take less on the disk."),
  ];
}

/** The first of `cards`, and a button for the others. */
function firstOf(cards, one, many) {
  const box = h("div", { class: "entries" }, cards.slice(0, FIRST));
  const others = cards.slice(FIRST);
  return [box, others.length > 0 && h("div", { class: "row more-of" }, h("button", { class: "button", type: "button", onclick: (e) => { e.currentTarget.parentElement.remove(); box.append(...others); others[0].querySelector("summary, a").focus(); } }, `Show ${count(others.length, `other ${one}`, `other ${many ?? `${one}s`}`)}`))];
}

function drawTrees(trees) {
  if (!trees.length) return [h("h2", { class: "section-title" }, "Projects"), h("p", { class: "lead" }, "Nothing is kept for any project yet.")];
  const sorted = trees.toSorted((a, b) => b.own_bytes - a.own_bytes);
  const gone = sorted.filter((tree) => tree.state === "dead");
  const named = (tree) => tree.project ?? `Tree ${tree.id}`;
  const short = (tree) => named(tree).split("/").pop() || "/";
  const remove = (of) => async (e) => {
    const [first] = of;
    const lost = "What a sandbox there kept in its home goes for good, the history and the logins of its apps included.";
    const text = first.state === "dead"
      ? `${of.map(named).join(", ")}: ${of.length === 1 ? "this folder is" : "these folders are"} not there any more. If ${of.length === 1 ? "it is" : "one is"} on a disk that is only unplugged, keep it. ${lost}`
      : first.project
        ? `The folder ${named(first)} is not touched. ${lost} The rest is set up again when you next start a session there, which may download it.`
        : `sbx does not know which project it was made for. ${lost}`;
    await cleanAsked(e.currentTarget, of.length === 1 ? `Remove what sbx keeps for ${short(first)}?` : `Remove what sbx keeps for ${of.length} projects?`, text, "Remove it",
      { what: "trees", trees: of.map(({ id, state }) => ({ id, state })) });
  };
  const button = (label, of) => h("button", { class: "button danger", type: "button", onclick: remove(of) }, label);
  const about = (tree) => [tree.project === project ? "this project" : TREES[tree.state], tree.project].filter(Boolean).join(", ");
  const card = (tree) => h("details", { class: "entry" },
    h("summary", {}, h("b", {}, short(tree)), h("span", { class: "about" }, about(tree)), h("span", { class: "size" }, sizeRead(tree.own_bytes, tree.unreadable))),
    h("div", { class: "inside" },
      h("dl", { class: "facts" },
        tree.project && [h("dt", {}, "Folder"), h("dd", { class: "mono" }, tree.project)],
        h("dt", {}, "Last used"), h("dd", {}, tree.last_used),
        h("dt", {}, "Holds"), h("dd", {}, tree.bytes > tree.own_bytes ? `${size(tree.bytes)}, of which ${size(tree.own_bytes)} is its own` : size(tree.bytes)),
        h("dt", {}, "Tree"), h("dd", { class: "mono" }, tree.id)),
      tree.state === "live" ? h("p", { class: "help" }, "A session is using it. Stop the session to remove this.")
        : tree.project === project ? h("p", { class: "help" }, "This page is on this project. Open another one to remove what is kept for this one.")
          : h("div", { class: "row end" }, button("Remove what is kept for it", [tree]))));
  return [
    h("h2", { class: "section-title" }, "Projects"),
    h("p", { class: "help" }, "What sbx keeps for each project, outside its folder: its programs, and what its sandboxes have in their home. The size is what the project does not share."),
    ...firstOf(sorted.map(card), "project"),
    gone.length > 1 && h("div", { class: "row more-of" }, button(`Remove the ${gone.length} whose project is gone`, gone)),
  ];
}

function drawHomes({ apps, total_bytes: total }) {
  const homes = apps.filter((app) => app.home_bytes !== null).toSorted((a, b) => b.home_bytes - a.home_bytes);
  if (!homes.length) return [h("h2", { class: "section-title" }, "Apps"), h("p", { class: "lead" }, "No app has a home yet.")];
  const card = (app) => {
    const { name } = app;
    const held = asker("homes", "Reading every file it holds…", (told) => drawHeld(name, told), (of) => of.project === project && of.asked.app === name);
    const whole = app.profile ? `Delete ${name} and its home?` : `Delete the home of ${name}?`;
    return h("details", { class: "entry" },
      h("summary", {}, h("b", {}, name), h("span", { class: "about" }, !app.profile && "not in your apps"), h("span", { class: "size" }, sizeRead(app.home_bytes, app.unreadable))),
      h("div", { class: "inside" },
        h("p", { class: "help" }, `Kept in: ${app.home_locations}.`),
        h("div", { class: "row" },
          h("button", { class: "button", type: "button", onclick: () => held.ask({ what: "home", app: name }) }, "See what it holds"),
          check("Check for unused tools", { what: "tools", app: name })),
        held.box,
        h("div", { class: "row end" },
          check("Empty its home…", { what: "home", app: name }),
          h("button", { class: "button danger", type: "button", onclick: (e) => cleanAsked(e.currentTarget, whole, [
            `${app.profile ? "The file that describes it goes, and every home it has with" : "Every home it has goes, with"} its tools, its settings, its history and its logins, in every project. It cannot be undone.`,
            "What the file of a project says of the app stays there.",
          ], "Delete", { what: "app", app: name, file: Boolean(app.profile) }) }, app.profile ? "Delete the app and its home…" : "Delete its home…"))));
  };
  return [
    h("h2", { class: "section-title" }, "Apps"),
    h("p", { class: "help" }, `The home of each app holds its tools, its settings and its logins: ${size(total)} in all.`),
    ...firstOf(homes.map(card), "app"),
    h("div", { class: "row more-of" }, check("Check every app for unused tools", { what: "tools", app: null })),
    h("p", { class: "hint" }, "A tool is unused when neither this project nor the settings of every project ask for it. One that another project alone asks for counts as unused, and is installed again there when it is needed."),
  ];
}

/** What a store holds that nothing uses, and what it holds twice. */
function drawSweeps() {
  let all = false;
  const about = h("div", {});
  const segment = (label, on) => h("button", { type: "button", "aria-pressed": String(all === on), onclick: (e) => { all = on; for (const other of e.currentTarget.parentElement.children) other.setAttribute("aria-pressed", String(other === e.currentTarget)); draw(); } }, label);
  const draw = () => about.replaceChildren(
    h("p", { class: "help" }, all ? "Also the programs all projects share, the images nothing names any more, and the files sessions left behind when they were cut short." : "The programs of this project that its settings no longer ask for, and the builds a newer one replaced."),
    h("div", { class: "row" }, check("Check what can go", { what: "unused", all }),
      h("button", { class: "button", type: "button", onclick: (e) => cleanAsked(e.currentTarget, "Merge identical files?", "Files that hold the same thing are replaced by one copy with several names. Nothing is lost, and it cannot be taken back.", "Merge them", { what: "copies", all }) }, "Merge identical files")),
    h("p", { class: "hint" }, "A check only tells what can go. It gets this project ready first, as starting a session does, which may download."));
  draw();
  return [
    h("h2", { class: "section-title" }, "What nothing uses any more"),
    h("div", { class: "segments choice", role: "group", "aria-label": "Where to look" }, segment("In this project", false), segment("Everywhere", true)),
    about,
  ];
}

/** Run the cleaning `of` in the project `at`, and turn the page to how it goes. */
const clean = (at, check, of) => turnTo("#/storage", call("clean", { project: at, check, of }));

/** What each home of an app holds, with a button that looks at what goes with a part of it. */
function drawHeld(app, { homes, pools }) {
  const row = ({ rel, bytes, unreadable }) => h("li", {}, h("code", {}, rel), h("span", { class: "size" }, sizeRead(bytes, unreadable)),
    check("Remove…", { what: "entry", app, entry: rel }, { class: "quiet", "aria-label": `Remove ${rel}…` }));
  const equipped = pools.filter(({ tools }) => tools.length);
  return h("div", {},
    homes.map(({ location, entries }) => [
      homes.length > 1 && h("h3", {}, location[0].toUpperCase() + location.slice(1)),
      entries.length ? h("ul", { class: "holds" }, entries.map(row)) : h("p", { class: "help" }, "It is empty."),
    ]),
    equipped.length > 0 && [h("h3", {}, "Tools it installed for one project"),
      h("ul", { class: "holds" }, equipped.map(({ project_id: tree, tools, bytes, unreadable }) => h("li", {},
        h("span", {}, tools.map(({ token }) => token).join(", "), h("small", {}, `Tree ${tree}`)), h("span", { class: "size" }, sizeRead(bytes, unreadable)))))]);
}

/** A button that looks at what a cleaning would take. */
function check(label, of, how = { class: "button" }) {
  return h("button", { ...how, type: "button", onclick: async (e) => {
    const button = e.currentTarget;
    button.disabled = true;
    try {
      await clean(project, true, of);
    } catch (error) {
      button.disabled = false;
      inform("It was not checked", [coded(error.message)]);
    }
  } }, label);
}

/** Run the cleaning `of` once the person agrees to it. */
async function cleanAsked(button, title, text, yes, of) {
  if (!(await ask(title, text, yes))) return;
  button.disabled = true;
  try {
    await clean(project, false, of);
  } catch (error) {
    button.disabled = false;
    inform("Nothing was removed", [coded(error.message)]);
  }
}

/** What is said of each cleaning: while it is looked for, what a check found, what it takes when it
 * is not a check, and what is asked before that. */
const CLEANINGS = {
  unused: { looks: "Looking for what nothing uses", found: "What nothing uses any more", goes: "Freeing room", yes: "Remove it", title: () => "Remove what nothing uses?", loses: "It cannot be taken back. What turns out to be needed is downloaded or built again." },
  copies: { goes: "Merging identical files" },
  trees: { goes: "Removing what is kept for projects" },
  tools: { looks: "Looking for unused tools", found: "Tools nothing asks for", goes: "Removing unused tools", yes: "Remove them", title: ({ app }) => `Remove the tools nothing asks for${app ? ` from ${app}` : ""}?`, loses: "It cannot be taken back. A tool that turns out to be needed is installed again." },
  home: { looks: "Looking at what its home holds", found: "What its home holds", goes: "Emptying its home", yes: "Empty it", title: ({ app }) => `Empty the home of ${app}?`, loses: "Its settings, its history and its logins go for good, in every project. The file that describes the app is not touched." },
  entry: { looks: "Looking at what would go", found: "What would go", goes: "Removing it", yes: "Remove it", title: ({ app, entry }) => `Remove ${entry} from the home of ${app}?`, loses: "It goes from every home the app has, for good, and so does each tool that is listed with it because nothing asks for it any more." },
  app: { goes: "Deleting the app" },
};

/** How a cleaning goes, or what a check of one finds. */
function drawCleaning(cleaning) {
  const { id, project: at, of: { check: checks, of } } = cleaning;
  const say = CLEANINGS[of.what];
  const goes = ({ state: how, code, why }, run, { button, over, going }) => {
    const done = button(checks ? "Back" : "Done", () => leaveRun(id, "#/storage", async () => {
      // What it freed is known once it is measured again, which is left to the person when nothing was.
      const measured = !checks && (await call("measured", {}).catch(() => undefined));
      if (measured && Object.keys(measured.made).length) await call("measure", { project }).catch(() => {});
    }));
    const again = button("Check again", () => clean(at, true, of));
    const apply = button(`${say.yes}…`, async () => {
      if (await ask(say.title(of), say.loses, say.yes)) await clean(at, false, of);
    }, "danger");
    if (how === "under way") return [checks ? say.looks : say.goes, () => going(checks)];
    if (how === "stopped") return ["Stopped before its end", () => over("", ["None of what it found is gone."], again, done)];
    if (checks && code === 0) return [say.found, () => over("", ["What it said tells what can go, and what would be left alone. None of it is gone yet, and it is worked out again when you remove it."], apply, done)];
    // What stopped the look at one store or one home would stop its removal; among all the apps, the
    // others can still go.
    if (checks) return ["Not everything could be looked at", () => over("bad", [`What it said tells what, and why (${why}).`], again, of.what === "tools" && !of.app && apply, done)];
    if (code === 0) return ["The cleaning has ended", () => over(run.warned.length ? "waits" : "", ["What it said tells what was freed, and what was left alone."], done)];
    return ["A part was left as it was", () => over("bad", [`What it said tells which, and why (${why}).`], done)];
  };
  return drawRun("cleaning", cleaning, goes);
}

// ---------------------------------------------------------------- plugins, and the stores they come from

/** What a plugin of each kind is for, in a few words. */
const PLUGIN_KINDS = { resolver: ({ scheme }) => `reads ${scheme}:// credentials`, broker: () => "stands in front of a service", signer: () => "signs requests" };
/** What is wrong with a plugin whose files are not as they were installed. */
const PLUGIN_CHANGED = { modified: "changed since it was installed", unreadable: "its files cannot be read" };
/** What was last typed to add a store or a plugin, kept so that what failed is corrected and not typed again. */
const adding = { from: "store", name: "", url: "", key: "", dir: "" };
/** What was last typed of a volume. */
const holding = { from: undefined, image: undefined, size: "200G", label: "", twice: false };
/** What was last typed to sign a store. */
const signing = { dir: "", keyFile: "", rev: "" };

/** Run the plugin verb `of` from the project `at`, and turn the page to how it goes. */
const act = (at, of) => turnTo("#/plugins", call("act", { project: at, of }));

/** A button that has `run` do `of`, a plugin verb unless told otherwise, once the person agrees when
 * there is something to `lose`. */
function acts(label, of, lose, kind = "", run = (what) => act(project, what)) {
  return h("button", { class: `button ${kind}`, type: "button", onclick: async (e) => {
    const button = e.currentTarget;
    if (lose && !(await ask(lose.title, lose.text, lose.yes))) return;
    button.disabled = true;
    try {
      await run(of);
    } catch (error) {
      button.disabled = false;
      inform("Nothing was done", [coded(error.message)]);
    }
  } }, label);
}

const removes = (plugin) => acts("Remove…", { what: "remove", plugin }, { title: `Remove ${plugin}?`, text: "Its files go for good, with all it kept: a login it holds is lost. A setting that names it stops working.", yes: "Remove it" }, "danger");

async function drawPlugins() {
  const { run } = await call("acting", {});
  if (run) return drawAct(run);
  const { dir, installed, stores } = await call("plugins", { project });
  const said = [...new Set([...(installed.told?.warnings ?? []), ...(installed.told ? installed.said : []), ...(stores.told ? stores.said : [])])];
  const settings = h("a", { href: linkTo({ kind: "global" }, "plugins") }, "Plugin settings");
  return [
    h("h1", {}, "Plugins"),
    h("p", { class: "lead" }, "Programs that work beside sbx, outside the sandboxes: they read a credential where you keep it, stand in front of a service of this machine, or sign requests."),
    h("dl", { class: "facts wide" }, h("dt", {}, "Kept in"), h("dd", { class: "mono" }, dir)),
    said.length > 0 && h("div", { class: "notice waits" }, said.map((line) => h("p", {}, coded(line)))),
    unread(installed.unread),
    h("div", { class: "two" },
      h("div", {},
        installed.told && drawInstalled(installed.told, stores.told?.stores ?? []),
        h("p", { class: "hint" }, "A plugin runs only once a setting names it. What each is given is in ", settings, "."),
        h("h2", { class: "section-title" }, "Stores"),
        h("p", { class: "help" }, "A store lists plugins and signs what it lists. sbx installs from it only what that signature covers."),
        unread(stores.unread),
        stores.told && drawStores(stores.told.stores, installed.told)),
      h("div", {}, drawAdding(), drawSigning())),
  ];
}

function drawInstalled({ resolvers, brokers, signers, conflicts, name_conflicts: names, all_read: whole }, stores) {
  const listed = (plugin) => plugin.origin.kind === "store" && stores.find(({ name }) => name === plugin.origin.store)?.plugins.find(({ name }) => name === plugin.dir);
  const other = (plugin) => { const entry = listed(plugin); return entry && entry.state === "other-build" && entry; };
  const all = [["resolver", resolvers], ["broker", brokers], ["signer", signers]].flatMap(([kind, plugins]) => plugins.map((plugin) => ({ kind, ...plugin })));
  // sbx takes them all at once, but for one whose store is signed by another key.
  const moved = all.filter((plugin) => other(plugin) && !other(plugin).other_key);
  // The files of one that changed go back to those of the build it was, by the same command.
  const altered = all.filter((plugin) => PLUGIN_CHANGED[plugin.integrity] && listed(plugin));
  const replaced = altered.filter((plugin) => !listed(plugin).other_key);
  const card = (plugin) => {
    const entry = other(plugin);
    const changed = altered.includes(plugin);
    const offered = entry || (changed && listed(plugin).state === "installed" && listed(plugin));
    const wrong = [!plugin.healthy && "cannot run", PLUGIN_CHANGED[plugin.integrity]].filter(Boolean);
    const inside = h("div", { class: "inside" });
    const read = async (e) => {
      if (!e.currentTarget.open) {
        // What could not be read is asked again when the card opens next.
        if (inside.dataset.failed) inside.replaceChildren();
        return;
      }
      if (inside.childElementCount) return;
      delete inside.dataset.failed;
      inside.append(h("p", { class: "help" }, "Reading what it may reach."));
      try {
        const { told: about, unread: why, said } = await call("plugin", { project, key: pluginKey(plugin) });
        if (why) inside.dataset.failed = "true";
        inside.replaceChildren(...[why ? unread(why) : drawDetail(plugin, about, said, offered), entry && drawGains(entry), h("div", { class: "row end" }, offered && takes(offered, { what: "upgrade", plugin: plugin.dir }, changed), removes(plugin.dir))].flat(Infinity).filter(Boolean));
      } catch (error) {
        inside.dataset.failed = "true";
        inside.replaceChildren(unread(error.message));
      }
    };
    return h("details", { class: "entry", ontoggle: read },
      h("summary", {}, h("b", {}, plugin.name), h("span", { class: `about${wrong.length ? " bad" : ""}` }, wrong.join(", ") || entry?.why || PLUGIN_KINDS[plugin.kind](plugin))), inside);
  };
  const contested = (what, plugins) => h("div", { class: "notice bad" },
    h("p", {}, `${plugins.length} plugins claim `, h("code", {}, what), ". None of them is used until one is left."),
    h("ul", { class: "offers" }, plugins.map((plugin) => h("li", {}, h("b", {}, plugin), removes(plugin)))));
  return [
    h("h2", { class: "section-title" }, "Installed"),
    ...conflicts.map(({ scheme, plugins }) => contested(`${scheme}://`, plugins)),
    ...names.map(({ name, plugins }) => contested(name, plugins)),
    all.length > 0 && h("div", { class: "entries" }, all.map(card)),
    !whole && unread("Not every folder of a plugin could be read: there may be plugins that are not shown here."),
    whole && !all.length && h("p", { class: "lead" }, `No plugin is installed yet. ${stores.length ? "Install one that a store lists." : "Add a store, then install one it lists."}`),
    moved.length > 1 && h("div", { class: "row more-of" }, acts(`Take the version the store lists for all ${moved.length}…`, { what: "upgrade", plugin: null }, { title: `Change ${new Set([...moved, ...replaced]).size} plugins?`, text: ["Each becomes the version its store lists, which can be an earlier one. What it kept stays.", ...moved.map(other).filter(({ gains }) => gains?.length).map(({ name, gains }) => [h("b", {}, name), " may then: ", coded(gains.join("; ")), "."]), ...replaced.map(({ name }) => ["The files of ", h("b", {}, name), " were changed: they are replaced, and what was changed in them is lost."])], yes: "Change them" })),
  ];
}

/** The button that takes the build a store lists, once the person agrees to what it may do more, to
 * the key it is signed by, when that is another one, and to lose what was `changed` in the files of
 * the one installed. None where sbx would refuse that build. */
const takes = ({ name, state, version, gains, refused, other_key: signed }, of, changed) => {
  const more = gains?.length > 0;
  const back = state === "installed";
  const text = [
    signed && "Its store is signed by another key than when this plugin was installed: it may be another publisher's. Take it only if you know whose key that is.",
    ...(more ? ["This version may do what the installed one cannot. It may:", ...gains.map(coded)] : []),
    changed && "Its files are not the ones that were installed. They are replaced, and what was changed in them is lost. What it kept stays.",
  ].filter(Boolean);
  const label = back ? "Put its files back" : `Take ${version ? `v${version}` : "the store's version"}`;
  const title = signed ? `Take ${name} under another key?` : more ? `Let ${name} do more?` : `Replace the files of ${name}?`;
  return !refused && acts(`${label}${text.length ? "…" : ""}`, of, text.length > 0 && { title, text, yes: back ? "Put them back" : "Take it" }, "primary");
};

/** What the build a store lists may do that the installed one cannot, or why sbx refuses that build. */
const drawGains = ({ gains, refused }) => (refused
  ? h("div", { class: "notice bad" }, h("p", {}, "The version its store lists cannot be taken: ", coded(refused)))
  : gains?.length > 0 && h("div", { class: "notice waits" }, h("p", {}, "The version its store lists may do more. It may:"), h("ul", {}, gains.map((gain) => h("li", {}, coded(gain))))));

/** What `sbx plugins info` finds a plugin by. A scheme is written as one, since a plugin of another
 * kind may have that word for its name. */
const pluginKey = ({ scheme, name }) => (scheme ? `${scheme}://` : name);

/** The button that installs the plugin `entry` of `store`, once the person has seen all it may
 * reach. What cannot be told leaves the choice to them: the install holds the plugin to what its
 * store signed. */
const installs = (store, entry) => h("button", { class: "button", type: "button", onclick: async () => {
  const id = freshId();
  const { button, fill, open } = laterDialog(id, [h("h2", { id }, `Install ${entry.name}?`)]);
  const failed = h("div", { role: "status" });
  const cancel = () => button("Cancel", () => {});
  const go = () => button("Install it", async () => {
    try {
      await act(project, { what: "take", store: store.name, plugin: entry.name });
    } catch (error) {
      failed.replaceChildren(unread(error.message));
      return false;
    }
  }, true);
  fill(h("p", { class: "help" }, "Reading what it may reach."), h("div", { class: "row" }, cancel()));
  open();
  let reach;
  try {
    const { told, unread: why, said } = await call("plugin", { project, store: store.name, key: entry.name });
    // Nothing is kept of it on this machine yet: what its store signed is what it would be.
    const here = { healthy: true, origin: { kind: "store", store: store.name, url: store.url } };
    reach = why ? unread(why) : drawDetail({ ...entry, dir: entry.name }, { ...told, ...here }, said);
  } catch (error) {
    reach = unread(error.message);
  }
  fill(reach, failed, h("div", { class: "row" }, cancel(), go()));
} }, "Install…");

/** All that a plugin declares, in the words of the person who lets it in. `offered` is what its
 * store lists in place of its files, when something is. */
function drawDetail(plugin, about, said, offered) {
  const { grant, broker, signer } = about;
  const names = (words) => words.map((word, i) => [i > 0 && ", ", h("code", {}, word)]);
  const row = (label, value) => value && [h("dt", {}, label), h("dd", {}, value)];
  const some = (label, words) => words.length > 0 && row(label, names(words));
  const from = { local: () => (about.origin.path ? h("code", {}, about.origin.path) : "A folder of this machine"), store: () => ["The store ", h("b", {}, about.origin.store), about.origin.url && [", ", h("code", {}, about.origin.url)]], unknown: () => "Not known: it was put there by hand" }[about.origin.kind]();
  return [
    about.description && h("p", {}, about.description),
    PLUGIN_CHANGED[about.integrity] && h("div", { class: "notice bad" }, h("p", {}, about.integrity === "modified" ? `Its files are not the ones that were installed.${offered ? "" : " Unless you changed them yourself, remove it and install it again."}` : "Its files cannot all be read, so nothing tells whether they are the ones that were installed.")),
    !about.healthy && h("div", { class: "notice bad" }, h("p", {}, "Its program cannot run as it is: ", coded(about.unhealthy_why), ".")),
    said.length > 0 && h("div", { class: "notice waits" }, said.map((line) => h("p", {}, coded(line)))),
    h("dl", { class: "facts reach" },
      row("Version", about.version), row("From", from),
      plugin.dir !== plugin.name && row("Folder", h("code", {}, plugin.dir)),
      about.integrity === "unrecorded" && row("Files", "Nothing was kept to compare them with")),
    h("h3", {}, "What it may reach"),
    h("dl", { class: "facts reach" },
      row("Network", grant.network ? "Yes" : "No"),
      some("Programs it runs", grant.programs), some("Files it reads", grant.allow_paths), some("Hidden in them", grant.mask_paths),
      some("Variables it reads", grant.allow_env), some("Files named by", grant.allow_env_paths), some("Goes through", grant.brokers),
      grant.state && row("Keeps files in", grant.state_dir ? h("code", {}, grant.state_dir) : "No place could be given to it")),
    broker && [h("h3", {}, "The service it stands in front of"), h("dl", { class: "facts reach" },
      row("Service", broker.bound ? h("code", {}, broker.bound.socket) : broker.bound_known ? "None: no setting names it, so it is not in use" : "Not known: the settings could not be read"),
      broker.bound && row("Allows", broker.bound.allow.length ? names(broker.bound.allow) : "What it decides with an empty list"),
      row("Answers", broker.inspect_replies ? "It rules on them too" : "They pass without it seeing them"),
      row("Credential", broker.uses_secret ? "It may be handed a stand-in for one, never the credential" : "It is never handed one"))],
    signer && [h("h3", {}, "What it signs"), h("dl", { class: "facts reach" },
      row("Sets", names(signer.sets_headers)),
      row("Sees", ["The method, the host and the address of a request", signer.sees_headers.length > 0 && [", and ", names(signer.sees_headers)], signer.body_digest && `, and the ${signer.body_digest} digest of its body`]),
      row("Credential", signer.reads_secret ? "It is handed the credential itself" : "It is handed a stand-in, never the credential"))],
  ];
}

function drawStores(stores, installed) {
  if (!stores.length) return h("p", { class: "lead" }, "No store is configured.");
  const altered = ({ name }) => [installed?.resolvers, installed?.brokers, installed?.signers].flat().some((plugin) => plugin?.dir === name && PLUGIN_CHANGED[plugin.integrity]);
  const offer = (store) => (entry) => h("li", {},
    h("div", {}, h("b", {}, entry.name), " ", h("small", {}, [PLUGIN_KINDS[entry.kind](entry), entry.version && `v${entry.version}`].filter(Boolean).join(", ")), entry.description && h("p", { class: "help" }, entry.description),
      entry.why && h("p", { class: `hint${["disabled", "contested"].includes(entry.state) ? " bad" : ""}` }, entry.state === "disabled" ? `Installed and not used: ${entry.why}` : entry.why),
      drawGains(entry)),
    entry.state === "free" ? installs(store, entry)
      : entry.state === "other-build" ? takes(entry, { what: "upgrade", plugin: entry.name }, altered(entry))
        : entry.state === "installed" && h("span", { class: "hint" }, "Installed"));
  const card = (store) => h("details", { class: "entry", open: stores.length === 1 },
    h("summary", {}, h("b", {}, store.name), h("span", { class: "about" }, [count(store.plugins.length, "plugin"), store.key_unconfirmed && "key not confirmed"].filter(Boolean).join(", "))),
    h("div", { class: "inside" },
      h("dl", { class: "facts" }, h("dt", {}, "Address"), h("dd", { class: "mono" }, store.url), store.locked_rev !== null && [h("dt", {}, "Revision"), h("dd", {}, store.locked_rev)], h("dt", {}, "Key"), h("dd", { class: "mono" }, store.key)),
      store.key_unconfirmed && drawConfirm(store),
      store.catalogue_readable ? h("ul", { class: "offers" }, store.plugins.map(offer(store))) : unread("What it lists could not be read. Look for new versions to fetch it again."),
      drawNewKey(store),
      h("div", { class: "row end" }, acts("Look for new versions", { what: "update-store", store: store.name }),
        acts("Remove the store…", { what: "remove-store", store: store.name }, { title: `Remove the store ${store.name}?`, text: "What was installed from it stays, and has no new versions until the store is added again.", yes: "Remove it" }, "danger"))));
  return h("div", { class: "entries" }, stores.map(card));
}

/** A text field of a form, with what is typed in it kept in `at`. */
function typed(at, name, label, help, props) {
  const id = freshId();
  return h("div", { class: "field" }, h("div", { class: "field-head" }, h("label", { for: id }, label)), h("p", { class: "help" }, help),
    h("input", { id, class: "mono", type: "text", autocomplete: "off", autocapitalize: "off", spellcheck: "false", value: at[name], ...props, oninput: (e) => { at[name] = e.target.value; props?.oninput?.(); } }));
}

/** A form that has `run` do what `of()` gives, if anything, which is a plugin verb unless told
 * otherwise. It says beside itself why it could not. */
function actForm(fields, go, of, run = (what) => act(project, what)) {
  const failed = h("div", { role: "status" });
  return h("form", { class: "fields", onsubmit: async (e) => {
    e.preventDefault();
    go.disabled = true;
    failed.replaceChildren();
    try {
      const what = await of();
      if (what) await run(what);
    } catch (error) {
      failed.replaceChildren(unread(error.message));
    }
    go.disabled = false;
  } }, fields, h("div", { class: "go" }, failed, h("div", { class: "row" }, go)));
}

/** Where the key of a store trusted by the one it ships is confirmed: that key is not offered as the answer. */
function drawConfirm(store) {
  const given = { key: "" };
  return h("div", { class: "notice waits" }, h("p", {}, "Nothing outside this store confirms its key. Get it from its author, or from a page the store does not control, and enter it here to compare the two."),
    actForm([typed(given, "key", "The key you obtained", "64 characters, from anywhere but this page.")], h("button", { class: "button" }, "Compare"), () => ({ what: "confirm-key", store: store.name, key: given.key })));
}

/** Where a store that its author signs with another key is given that key. */
function drawNewKey(store) {
  const given = { key: "" };
  return h("details", { class: "more" }, h("summary", {}, "Its author changed the key"),
    h("p", { class: "help" }, "A store signed with another key is refused, since one that was taken over is signed with another key too. When its author says that the key changed, somewhere the store does not control, enter the new one."),
    actForm([typed(given, "key", "The new key", "64 characters, from anywhere but the store.")], h("button", { class: "button" }, "Change the key…"), async () => {
      const key = given.key.trim();
      // One that is no key is refused with the reason, and there is nothing to agree to.
      const sure = !/^[0-9a-f]{64}$/i.test(key) || await ask(`Change the key of ${store.name}?`, [
        ["It has: ", h("code", {}, store.key)], ["It would have: ", h("code", {}, key.toLowerCase())],
        "Whoever holds the new key can have you install their plugins. The change is made only if that key signs what the store lists now.",
      ], "Change the key");
      return sure && { what: "change-key", store: store.name, key };
    }));
}

/** Where the plugins of a folder are signed, for others to add as a store. */
function drawSigning() {
  return h("details", { class: "more section-title" }, h("summary", {}, "Sign a store of your own"),
    h("p", { class: "help" }, "Lists the plugins of a folder and signs the list, so that others can add the folder as a store. Nothing is sent: you then publish the folder as a git repository."),
    actForm([
      typed(signing, "dir", "Folder of the store", "Its full path. It holds a folder named plugins, with a folder for each plugin.", { placeholder: "/path/to/the/store" }),
      typed(signing, "keyFile", "Key file", "Its full path. The same key signs every version of the store, and one is made there when there is none.", { placeholder: "/path/to/store.key" }),
      typed(signing, "rev", "Revision", "Leave it empty for the one after the last.", { inputmode: "numeric" }),
    ], h("button", { class: "button" }, "Sign it…"), async () => {
      const [dir, keyFile] = [signing.dir.trim(), signing.keyFile.trim()];
      const asked = signing.rev.trim() ? Number(signing.rev) : null;
      if (asked !== null && !(Number.isSafeInteger(asked) && asked >= 0)) throw new Error("A revision is a whole number.");
      const now = await call("ahead", { project, dir, key_file: keyFile, rev: asked });
      const sure = await ask(`Sign ${dir}?`, [
        `It becomes revision ${now.rev}. A list that is already there is replaced.`,
        now.past !== null && `The folder is at revision ${now.past} already: those who fetched it refuse an older one.`,
        now.new_key
          ? ["There is no key yet, so one is made in ", h("code", {}, keyFile), ". Keep it: without it, no later version of the store is accepted by those who added it. Whoever reads it can sign in your name."]
          : ["It is signed with the key in ", h("code", {}, keyFile), "."],
        now.in_dir ? "That file is in the folder itself: whoever gets the store gets the key with it. Keep it elsewhere."
          : now.in_project && "That file is in the folder of this project, which its sandboxes can read. Keep it elsewhere.",
      ].filter(Boolean), "Sign it");
      return sure && { what: "publish", dir, key_file: keyFile, asked, rev: now.rev, new_key: now.new_key };
    }));
}

function drawAdding() {
  const box = h("div", {});
  const segment = (label, from) => h("button", { type: "button", "aria-pressed": String(adding.from === from), onclick: () => { adding.from = from; draw(); $(`[aria-pressed="true"]`, box).focus(); } }, label);
  const draw = () => {
    const store = adding.from === "store";
    const go = h("button", { class: "button primary" }, store ? "" : "Install it");
    const word = () => { go.textContent = adding.key.trim() ? "Add the store" : "Look at its key"; };
    if (store) word();
    box.replaceChildren(
      h("div", { class: "segments choice", role: "group", "aria-label": "Where from" }, segment("A store", "store"), segment("A plugin in a folder", "folder")),
      store
        ? actForm([
          typed(adding, "name", "Name", "What you call it here: letters, digits, dots, dashes.", { placeholder: "team" }),
          typed(adding, "url", "Address", "The git repository it is published in.", { placeholder: "https://example.org/plugins.git" }),
          typed(adding, "key", "Key", "64 characters, given by its author. Leave it empty to see the key the store ships, and decide then.", { oninput: word }),
        ], go, () => ({ what: "add-store", name: adding.name.trim(), url: adding.url.trim(), key: adding.key.trim() || null, shipped: false }))
        : actForm([
          typed(adding, "dir", "Folder", "Its full path. It holds a plugin.toml. No signature covers it: install what you wrote, or read.", { placeholder: "/path/to/the/plugin" }),
        ], go, () => ({ what: "install", dir: adding.dir.trim() })));
  };
  draw();
  return [h("h2", { class: "section-title" }, "Add"), box];
}

/** What is said of each plugin verb: while it runs, once it is done, and when it did not end well. */
const ACTS = {
  install: { goes: "Installing it", done: "It is installed", then: "Open it below to read what it may reach. It runs once a setting names it.", failed: "It did not all go through", why: "What it said tells why. One installed without a program it needs is listed all the same." },
  remove: { goes: "Removing it", done: "It is removed", failed: "It was not removed" },
  upgrade: { goes: "Taking the version its store lists", done: "It is done", then: "The next session you start uses what changed.", failed: "A part was left as it was" },
  "add-store": { goes: "Fetching the store", done: "The store is added", then: "Install what it lists from its card.", failed: "The store was not added" },
  "update-store": { goes: "Looking for new versions", done: "The store is up to date", then: "What it lists now is on its card, beside what is installed.", failed: "The store was not updated", why: "What it said tells why. What was known of it is kept. If the key changed, the one the store ships now is only what the store claims: ask its author, elsewhere, and enter the key you are given on the card of the store." },
  "confirm-key": { goes: "Comparing the keys", done: "The key is confirmed", failed: "The key is not confirmed", why: "What it said tells why. When the two keys differ, one of them is not the author's: find out which before you install anything more." },
  "change-key": { goes: "Changing the key of the store", done: "The key is changed", failed: "The key is not changed", why: "What it said tells why. The store keeps the key it had." },
  "remove-store": { goes: "Removing the store", done: "The store is removed", failed: "The store was not removed" },
  publish: { goes: "Signing the store", done: "The store is signed", then: "Publish the folder as a git repository. What it said tells the key to give to those who add the store: give it somewhere other than in the store.", failed: "The store was not signed" },
};
ACTS.take = ACTS.install;

/** How a plugin verb goes. */
function drawAct(acting) {
  const { id, project: at, of } = acting;
  const say = ACTS[of.what];
  const looks = of.what === "add-store" && !of.key && !of.shipped;
  const goes = ({ state: how, code, why }, run, { button, over, going }) => {
    const done = button(code === 0 ? "Done" : "Back", async () => {
      if (code === 0 && of.what === "add-store") Object.assign(adding, { name: "", url: "", key: "" });
      if (code === 0 && of.what === "install") adding.dir = "";
      await leaveRun(id, "#/plugins");
    });
    if (how === "under way") return [looks ? "Asking the store for its key" : say.goes, () => going(false)];
    if (looks) {
      // The command shows the key and configures nothing, which is a refusal, as is a store it cannot reach.
      const trust = button("Trust the key it ships…", async () => {
        if (await ask("Trust the key this store ships?", "Nothing outside the store confirms it: whoever holds that address could have you install their plugins. Once it is trusted, a store that comes with another key is refused, and you can still confirm it later. The store is read again for this, and may ship another key by then: its card shows the one that was kept. Enter the key you compared to have no other accepted.", "Trust it")) await act(at, { ...of, shipped: true });
      }, "danger");
      return ["The store is not added yet", () => over("", ["What it said tells the key the store ships, or why it could not be read. Compare that key with the one its author gives elsewhere, then go back and enter the one you obtained."], done, trust)];
    }
    if (code === 0) return [say.done, () => over(run.warned.length ? "waits" : "", say.then ? [say.then] : [], done)];
    return [say.failed, () => over("bad", [`${say.why ?? "What it said tells why."} (${why})`], done)];
  };
  return drawRun("acting", acting, goes, ["add-store", "update-store", "change-key"].includes(of.what) && "A store that does not answer is given up after five minutes.");
}

// ---------------------------------------------------------------- finding, choosing, telling

let index;
function settingsIndex() {
  if (index) return index;
  index = [];
  const seen = new Set();
  const walk = (type, path, section, home) => {
    for (const field of catalogue.types[type].fields) {
      const at = [...path, field.key];
      const where = path.length ? section : catalogue.sections.find((candidate) => candidate.fields.includes(field.key));
      const key = at.join(".");
      const elsewhere = { app: home !== "RawApp", base: home !== "RawConfig" }[field.in];
      if (field.key === "*" || !where || elsewhere || seen.has(`${home}${key}`)) continue;
      seen.add(`${home}${key}`);
      index.push({ label: field.label, path: key, section: where, home, only: field.only, words: `${field.label} ${field.help ?? ""} ${key} ${where.title} ${(field.options ?? []).map((option) => option.label).join(" ")}`.toLowerCase() });
      if (field.kind === "table") walk(field.type, at, where, home);
    }
  };
  walk("RawConfig", [], null, "RawConfig");
  walk("RawApp", [], null, "RawApp");
  walk("RawBundle", [], null, "RawBundle");
  return index;
}

/** The pages, and what can be done from anywhere, as the search box lists them. What starts or changes
 * something leads to the page that does it, once the person says so there. What concerns one app or one
 * session is `asked` for: it stays out of a list nothing was typed for. */
function placesToGo(scope) {
  const page = (href, label, words) => ({ label, about: "page", words, href });
  const action = (label, to, words, asked) => ({ label, about: "action", words, asked, ...(typeof to === "string" ? { href: to } : { act: to }) });
  return [
    ...Object.values(PAGES).flat().map(({ page: id, title, words }) => page(pageLink(id), title, words)),
    ...sectionsOf(scope).map((section) => page(linkTo(scope, section.id), section.title, `settings ${section.group}`)),
    action("Start a session", "#/start", "run command launch"),
    action("Import apps, bundles or network groups", "#/import", "file"),
    action("Open another project", chooseProject, "folder change switch"),
    action("Switch between light and dark", switchTheme, "theme"),
    ...[...new Set([...overview.apps, ...overview.here])].flatMap((name) => [
      action(`Start ${name}`, `#/start/${enc(name)}`, "app run launch", true),
      action(`Upgrade ${name}`, `#/upgrade/${enc(name)}`, "app update", true),
    ]),
    ...(live?.sessions ?? []).map(({ pid, start, name, project: at }) => ({ label: name, about: `session, process ${pid}`, words: `running ${at}`, asked: true, href: `#/activity/${pid}/${enc(start)}` })),
  ];
}

function find() {
  const scope = route.scope ?? { kind: "project" };
  const type = placeOf(scope).type;
  const home = type === "RawGroupFile" ? "RawConfig" : type;
  const input = h("input", { type: "search", "aria-label": "Find a page, an action, a setting or an app", placeholder: "Find a page, an action, a setting or an app", role: "combobox", "aria-expanded": "true", "aria-autocomplete": "list", "aria-controls": "found" });
  const results = h("div", { class: "results", id: "found", role: "listbox", "aria-label": "What is found" });
  const none = h("p", { class: "ask", role: "status" });
  const box = h("dialog", { class: "finder-box", "aria-label": "Find a page or a setting", onclose: () => box.remove(), onclick: (e) => { if (e.target === box) box.close(); } }, input, results, none);
  const go = ({ href, act }) => { box.close(); if (act) act(); else if (location.hash === href) drawPage(); else location.hash = href; };
  const target = type === "RawGroupFile" ? { kind: "project" } : scope;
  let at = 0;
  const draw = () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    const fits = (text) => words.every((word) => text.includes(word));
    const settings = settingsIndex().filter((entry) => entry.home === home && fits(entry.words) && (!entry.only || entry.only === target.kind));
    const near = (entry) => entry.label.toLowerCase().startsWith(words[0]) || entry.path?.split(".").pop().split("_").includes(words[0]);
    const nearest = (entries) => (words.length ? entries.sort((a, b) => Boolean(near(b)) - Boolean(near(a))) : entries);
    const places = placesToGo(target).filter((entry) => fits(`${entry.label} ${entry.words ?? ""} ${entry.about}`.toLowerCase()) && (words.length || !entry.asked));
    const named = words.length ? Object.entries(LIBRARY).flatMap(([kind, library]) => library.names().filter((name) => fits(`${name} ${library.one}`)).map((name) => ({ label: name, about: library.one, href: linkTo(kind === "app" ? scopeOfApp(name) : { kind, name }, null) }))) : [];
    const all = [...nearest([...named.slice(0, 6), ...places]), ...nearest(settings).map((entry) => ({ label: entry.label, about: entry.section.title, href: `${linkTo(target, entry.section.id)}/${enc(entry.path)}` })), ...named.slice(6)].slice(0, 40);
    at = Math.min(at, Math.max(all.length - 1, 0));
    // The keyboard stays in the field, which says what it is on.
    results.replaceChildren(...all.map((entry, i) => h("button", { type: "button", role: "option", id: `found-${i}`, tabindex: -1, "aria-selected": String(i === at), onclick: () => go(entry) }, h("span", {}, entry.label), h("small", {}, entry.about))));
    results.hidden = !all.length;
    none.textContent = all.length ? "" : "Nothing by that name.";
    if (all.length) input.setAttribute("aria-activedescendant", `found-${at}`);
    else input.removeAttribute("aria-activedescendant");
    results.children[at]?.scrollIntoView({ block: "nearest" });
  };
  input.addEventListener("input", () => { at = 0; draw(); });
  input.addEventListener("keydown", (e) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (step) { e.preventDefault(); at = Math.max(0, Math.min(results.children.length - 1, at + step)); draw(); }
    if (e.key === "Enter") { e.preventDefault(); results.children[at]?.click(); }
  });
  document.body.append(box);
  draw();
  box.showModal();
}

/** Turn the page to the project at `path`: whether it did, the person having a say where a change is unsaved. */
async function openProject(path) {
  if (path === project) return true;
  const waiting = [...drafts.values()].filter((draft) => draft.touched && draft.target.kind === "project");
  if (waiting.length && !(await ask("Leave without saving?", "The changes to this project's file are not saved.", "Leave"))) return false;
  const next = await call("overview", { project: path });
  looked = ++looks;
  overview = next;
  project = next.project;
  sessionStorage.setItem("sbx-project", project);
  drafts.delete("project/");
  drawFrame();
  await drawRoute();
  return true;
}

function chooseProject() {
  const input = h("input", { class: "mono", "aria-label": "Folder of the project", placeholder: "/path/to/a/project", spellcheck: "false", value: "" });
  const results = h("div", { class: "results" });
  const said = h("p", { class: "hint", role: "status", hidden: true });
  // A part of a name stands for the first of what it leaves in the list.
  const named = () => { const text = input.value.trim(); return text && !text.startsWith("/") ? results.firstChild?.dataset.path ?? text : text; };
  const box = h("dialog", { class: "finder-box", "aria-label": "Open a project", onclose: () => box.remove(), onclick: (e) => { if (e.target === box) box.close(); } },
    h("form", { onsubmit: (e) => { e.preventDefault(); go(named()); } }, input), results, h("div", { class: "ask" }, said, h("p", { class: "help" }, "A folder not listed is opened by its full path.")));
  const go = async (path) => {
    if (!path) return;
    try {
      if (await openProject(path)) box.close();
    } catch (e) {
      said.textContent = e.message;
      said.hidden = false;
    }
  };
  const draw = () => results.replaceChildren(...overview.projects.filter((path) => path.toLowerCase().includes(input.value.trim().toLowerCase())).map((path) =>
    h("button", { type: "button", "data-path": path, "aria-current": path === project ? "true" : null, onclick: () => go(path) }, h("span", { class: "mono" }, path), path === project && h("small", {}, "open"))));
  input.addEventListener("input", draw);
  document.body.append(box);
  draw();
  box.showModal();
}

function ask(title, text, yes, also) {
  return new Promise((answer) => {
    const id = freshId();
    const more = h("input", { type: "checkbox" });
    const box = h("dialog", { "aria-labelledby": id, onclose: () => { box.remove(); answer(box.returnValue === "yes" && { also: more.checked }); } },
      h("form", { class: "ask", method: "dialog" }, h("h2", { id }, title), [text].flat().map((line) => h("p", {}, line)),
        also && h("label", { class: "switch" }, more, also),
        h("div", { class: "row" }, h("button", { class: "button", value: "no", autofocus: true }, "Cancel"), h("button", { class: "button danger", value: "yes" }, yes))));
    document.body.append(box);
    box.showModal();
  });
}
function inform(title, lines) {
  const id = freshId();
  const box = h("dialog", { "aria-labelledby": id, onclose: () => box.remove() },
    h("form", { class: "ask", method: "dialog" }, h("h2", { id }, title), h("ul", {}, lines.map((line) => h("li", {}, line))), h("div", { class: "row" }, h("button", { class: "button" }, "Close"))));
  document.body.append(box);
  box.showModal();
}
/** Tell what was done, for a while, or until it is closed when it leaves something to do. */
function toast(text, stays = false) {
  const box = h("div", { class: "toast" }, h("span", {}, text), stays && h("button", { class: "quiet", type: "button", onclick: () => { box.remove(); $(".page").focus({ preventScroll: true }); } }, "Close"));
  $(".toasts")?.replaceChildren(box);
  if (!stays) setTimeout(() => box.remove(), 5000);
}

// ---------------------------------------------------------------- start

const dark = matchMedia("(prefers-color-scheme: dark)");
function setTheme() {
  document.documentElement.dataset.theme = localStorage.getItem("sbx-theme") ?? (dark.matches ? "dark" : "light");
}
function switchTheme() {
  localStorage.setItem("sbx-theme", document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  setTheme();
}

async function start() {
  setTheme();
  dark.addEventListener("change", setTheme);
  const [, ticket, page] = location.hash.match(/^#ticket=(\w+)(?:&page=(\w+))?$/) ?? [];
  if (ticket) {
    history.replaceState(null, "", page ? `/#/${page}` : "/");
    const answer = await fetch("/api/session", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ticket }) });
    const data = await answer.json();
    if (!answer.ok) return showSignIn(data.error);
    token = data.token;
    project = data.project;
    sessionStorage.setItem("sbx-session", token);
    sessionStorage.setItem("sbx-proof", data.proof ?? "");
    sessionStorage.setItem("sbx-project", project);
    sessionStorage.setItem("sbx-started-in", project);
  }
  if (!token || !project) return showSignIn();
  catalogue = await (await fetch("/catalogue.json")).json();
  let lostProject;
  overview = await call("overview", { project }).catch((e) => {
    // The folder it was on may be gone: the one the console was started in is there to go back to.
    const back = sessionStorage.getItem("sbx-started-in");
    if (e.status !== 422 || !back || back === project) throw e;
    lostProject = e.message;
    return call("overview", { project: back });
  });
  project = overview.project;
  sessionStorage.setItem("sbx-project", project);
  drawFrame();
  await drawRoute();
  listen();
  if (lostProject) inform("The project this page was on could not be opened", [lostProject, `The page is on ${project} now.`]);
  document.addEventListener("visibilitychange", () => { if (!document.hidden && token) listen(); });
  addEventListener("focus", () => { if (token) lookAgain(); });
  addEventListener("hashchange", drawRoute);
  addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && token) { e.preventDefault(); if (!$("dialog[open]")) find(); }
    if (e.key !== "Escape" || $("dialog[open]") || !token) return;
    if ($(".map.open")) { showMap(false); $(".menu-button").focus(); }
    showFile(false);
  });
  addEventListener("beforeunload", (e) => { if ([...drafts.values()].some((draft) => draft.touched)) e.preventDefault(); });
}
// A link pasted over an open console changes the fragment alone, which loads nothing.
addEventListener("hashchange", () => { if (location.hash.startsWith("#ticket=")) location.reload(); });
start().catch((e) => { if (token) document.body.replaceChildren(h("main", { class: "signin" }, h("h1", {}, "The console did not open"), h("p", {}, e.message), e.status === 422 && h("p", { class: "help" }, "Run ", h("code", {}, "sbx web"), " in a folder that is there, and open its link."))); });
