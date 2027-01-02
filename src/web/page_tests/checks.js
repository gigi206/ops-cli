// What the tests of the page read from it, set up before its own script.

const wrong = [];
addEventListener("error", (e) => wrong.push(`error: ${e.message}`));
addEventListener("unhandledrejection", (e) => wrong.push(`rejection: ${e.reason}`));
document.addEventListener("securitypolicyviolation", (e) => wrong.push(`policy: ${e.violatedDirective} ${e.blockedURI}`));

const shown = (el) => el.checkVisibility({ visibilityProperty: true, opacityProperty: true });
const listed = (el, attribute) => (el.getAttribute(attribute) ?? "").split(" ").filter(Boolean);
const briefly = (el) => `${el.tagName.toLowerCase()}.${el.className} "${el.textContent.trim().slice(0, 40)}"`;

/** The text of `el`, without what is there for the eye alone. */
const spoken = (el) => [...el.childNodes].map((node) => (node.nodeType === Node.TEXT_NODE ? node.data : node.nodeType === Node.ELEMENT_NODE && node.getAttribute("aria-hidden") !== "true" ? spoken(node) : "")).join("");
/** The name an assistive technology gives `el`. */
function nameOf(el) {
  const labels = listed(el, "aria-labelledby").map((id) => document.getElementById(id)?.textContent ?? "").join(" ");
  return (labels || el.getAttribute("aria-label") || [...(el.labels ?? [])].map((label) => label.textContent).join(" ")
    || (el.matches("button, a, summary") ? spoken(el) || [...el.querySelectorAll("img")].map((img) => img.alt).join(" ") : "")).trim();
}

/** What a screen reader could not make sense of. */
function unread() {
  const bad = [];
  const ids = [...document.querySelectorAll("[id]")].map((el) => el.id);
  for (const id of new Set(ids.filter((id, at) => ids.indexOf(id) !== at))) bad.push(`two elements are ${id}`);
  for (const attribute of ["aria-labelledby", "aria-describedby", "aria-controls", "aria-activedescendant", "for"])
    for (const el of document.querySelectorAll(`[${attribute}]`))
      for (const id of listed(el, attribute)) if (!document.getElementById(id)) bad.push(`${attribute}=${id} names nothing, on ${briefly(el)}`);
  for (const el of document.querySelectorAll("input, select, textarea, button, a, summary, dialog, [role=group], [role=radiogroup]"))
    if (shown(el) && !nameOf(el)) bad.push(`no name: ${briefly(el)}`);
  return bad;
}

const drawing = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
/** A colour as red, green, blue and opacity, whatever form the style gives it in. */
function parts(colour) {
  drawing.clearRect(0, 0, 1, 1);
  drawing.fillStyle = colour;
  drawing.fillRect(0, 0, 1, 1);
  const [r, g, b, a] = drawing.getImageData(0, 0, 1, 1).data;
  return [r, g, b, a / 255];
}
const over = ([r, g, b, a], [R, G, B]) => [r * a + R * (1 - a), g * a + G * (1 - a), b * a + B * (1 - a), 1];
function groundOf(el) {
  const layers = [];
  for (let up = el; up; up = up.parentElement) {
    const layer = parts(getComputedStyle(up).backgroundColor);
    if (layer[3] > 0) layers.unshift(layer);
    if (layer[3] > 0.99) break;
  }
  return layers.reduce((ground, layer) => over(layer, ground), [255, 255, 255, 1]);
}
const light = (colour) => colour.slice(0, 3).map((c) => c / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((sum, c, at) => sum + c * [0.2126, 0.7152, 0.0722][at], 0);
/** How much a colour stands out from its ground. */
function contrast(colour, ground) {
  const [a, b] = [light(over(parts(colour), ground)), light(ground)].sort((x, y) => y - x);
  return (a + 0.05) / (b + 0.05);
}
/** The line around what the keyboard is on, when it stands out less than WCAG 2 asks for. */
function ring() {
  const el = document.activeElement;
  const { outlineStyle, outlineColor, outlineOffset } = getComputedStyle(el);
  if (el === document.body || outlineStyle === "none") return [];
  const ratio = contrast(outlineColor, groundOf(parseFloat(outlineOffset) < 0 ? el : el.parentElement));
  return ratio < 3 ? [`the line around it, ${ratio.toFixed(2)}: ${briefly(el)}`] : [];
}
/** The text whose colour stands out from its ground less than WCAG 2 asks for at level AA. */
function faint() {
  const bad = new Set();
  const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (texts.nextNode()) {
    const el = texts.currentNode.parentElement;
    if (!texts.currentNode.data.trim() || !shown(el) || el.closest(":disabled, [aria-disabled=true], .terminal, .held")) continue;
    const { color, fontSize, fontWeight } = getComputedStyle(el);
    const large = parseFloat(fontSize) >= 24 || (parseFloat(fontSize) >= 18.66 && Number(fontWeight) >= 700);
    const ratio = contrast(color, groundOf(el));
    if (ratio < (large ? 3 : 4.5)) bad.add(`${ratio.toFixed(2)}: ${briefly(el)}`);
  }
  return [...bad];
}

/** What sticks out of the window, which the page would scroll sideways for. */
function wide() {
  const { scrollWidth, clientWidth } = document.documentElement;
  const page = document.querySelector(".page");
  return [
    scrollWidth > clientWidth && `the window scrolls sideways: ${scrollWidth} in ${clientWidth}`,
    page && page.scrollWidth > page.clientWidth && `the page scrolls sideways: ${page.scrollWidth} in ${page.clientWidth}`,
  ].filter(Boolean);
}

/** What the page says in its own place when it was not read, or its script failed to draw it. */
const instead = () => [...document.querySelectorAll(".page > .notice > h2")].filter((el) => el.textContent === "This page could not be read").map((el) => `in the place of the page: ${el.parentElement.textContent}`);

/** The calls the page waits for, but for the ones the server holds until something happens. */
const calls = new Set();
/** For how long an answer is held back, in milliseconds. */
let late = 0;
const real = globalThis.fetch;
globalThis.fetch = async (address, ...rest) => {
  const asked = {};
  if (!/\/api\/(live|screen|type)$/.test(address)) calls.add(asked);
  try {
    const answer = await real(address, ...rest);
    if (late && calls.has(asked)) await new Promise((then) => setTimeout(then, late));
    return answer;
  } finally {
    // What is drawn from the answer is drawn by then.
    setTimeout(() => calls.delete(asked), 30);
  }
};

/** The address the page draws. One a link leads to is told to it a moment later. */
let drawn = location.hash;
const follow = () => { drawn = location.hash; };
addEventListener("hashchange", follow);
const replace = history.replaceState.bind(history);
history.replaceState = (...asked) => { replace(...asked); follow(); };

/** What the next press is for, and whether it fell on it, told where it goes down. One that fell on
 * something else is kept from it. */
let aim;
const isOn = (el, at) => el.contains(at) || at.closest?.("label")?.control === el;
for (const kind of ["pointerdown", "mousedown", "pointerup", "mouseup", "click"]) {
  addEventListener(kind, (e) => {
    if (!aim) return;
    aim.fell ??= isOn(aim.el, e.target);
    if (!aim.fell) { e.preventDefault(); e.stopImmediatePropagation(); }
  }, true);
}

globalThis.sbx = {
  shown,
  /** Bring `el` in sight and have the next press be for it. Tells its middle, or nothing while it moves. */
  aims: async (el) => {
    if (!el?.isConnected) return null;
    el.scrollIntoView({ block: "center" });
    const before = el.getBoundingClientRect();
    await new Promise(requestAnimationFrame);
    const { x, y, width, height } = el.getBoundingClientRect();
    if (!el.isConnected || x !== before.x || y !== before.y) return null;
    aim = { el };
    return [x + width / 2, y + height / 2];
  },
  /** Whether the last press fell on what it was for. A page that came since has none to tell of. */
  fell: () => {
    const fell = !aim || aim.fell === true;
    aim = undefined;
    return fell;
  },
  /** Have what the page asks for from now on be answered `by` milliseconds later. */
  delays: (by) => { late = by; },
  settled: () => document.readyState === "complete" && drawn === location.hash && !calls.size && Boolean(document.querySelector(".page")?.childElementCount),
  links: () => [...new Set([...document.querySelectorAll('a[href^="#/"]')].map((el) => el.getAttribute("href")))],
  /** What a terminal on the page reads, its rows joined as one line that wraps. */
  screen: () => [...document.querySelectorAll(".terminal .past > div, .terminal .sheet > div")].map((row) => row.textContent).join(""),
  size: () => ({
    columns: Number(getComputedStyle(document.querySelector(".terminal")).getPropertyValue("--columns")),
    rows: document.querySelectorAll(".sheet > div").length,
  }),
  /** What its scripts let fall, and what its policy refused, since it was loaded or last asked. */
  thrown: () => wrong.splice(0),
  /** What is wrong with the page as it is now. */
  wrong: () => [...wrong.splice(0), ...unread(), ...faint(), ...ring(), ...wide(), ...instead()],
  /** The button, link or tab that reads `name`, in the dialog when there is one. */
  named: (name, within = document.querySelector("dialog[open]") ?? document) => [...within.querySelectorAll("button, a, summary")].find((el) => shown(el) && nameOf(el) === name),
  /** The field labelled `name`. */
  field: (name, within = document.querySelector("dialog[open]") ?? document) => [...within.querySelectorAll("input, select, textarea")].find((el) => nameOf(el).startsWith(name)),
  text: (selector) => document.querySelector(selector)?.innerText ?? "",
};
