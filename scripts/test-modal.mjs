// Tests for modal() in ui/core.js (dialogs opened from dialogs, double-clicks, Escape). Run: node scripts/test-modal.mjs
// shortcut: core.js needs a page, so this cuts modal() out of it and runs it on a tiny fake DOM; upgrade if modal() starts using more of the DOM.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const src = readFileSync(new URL("../ui/core.js", import.meta.url), "utf8");
const code = src.slice(src.indexOf("  const modals = [];"), src.indexOf("  const field ="));
assert.ok(code.includes("function modal("), "modal() found in core.js");

class El {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.childNodes = []; this.className = ""; this.hidden = false; }
  append(...k) { for (const x of k) if (x != null) this.childNodes.push(typeof x === "string" ? { text: x } : x); }
  replaceChildren(...k) { this.childNodes = []; this.append(...k); }
  set textContent(v) { this.childNodes = []; }
  get firstElementChild() { return this.childNodes[0]; }
  get firstChild() { return this.childNodes[0]; }
  querySelector() { return null; }
  focus() {}
  click() { return this.onclick && this.onclick(); }
}
const listeners = new Set();
const document = { addEventListener: (t, f) => listeners.add(f), removeEventListener: (t, f) => listeners.delete(f) };
const box = new El("div"); box.hidden = true; box.append(new El("div"));
const card = box.firstElementChild;
const h = (tag, props = {}, ...kids) => { const e = new El(tag); for (const [k, v] of Object.entries(props)) { if (v == null) continue; if (k === "class") e.className = v; else e[k] = v; } e.append(...kids.flat()); return e; };
const modal = new Function("$", "h", "document", code + "; return modal;")(() => box, h, document);
const key = (k, isTrusted = true) => { for (const f of [...listeners]) f({ key: k, target: { tagName: "INPUT" }, isTrusted, stopPropagation() {}, preventDefault() {} }); };
const buttons = () => card.childNodes[2].childNodes;
const tick = () => new Promise(r => setTimeout(r, 0));
const simple = (title, extra = []) => modal({ title, body: h("p"), actions: [{ label: "Cancel" }, ...extra] });
let passed = 0;
const test = async (name, fn) => { await fn(); assert.equal(box.hidden, true, "nothing left open"); assert.equal(listeners.size, 0, "no key handler left"); passed++; console.log("ok -", name); };

await test("a dialog opened from a dialog's button hides it, and the outer one comes back; Enter goes to the inner one only", async () => {
  let saved = 0, inner;
  const outer = modal({ title: "Edit server", body: h("p"), actions: [{ label: "Cancel" },
    { label: "Ignore certificate...", onClick: async () => { inner = modal({ title: "Sure?", body: h("p"), actions: [{ label: "No" }, { label: "Yes", kind: "primary", value: true }] }); await inner; return false; } },
    { label: "Save", kind: "primary", value: "saved", onClick: () => { saved++; } }] });
  const outerKids = [...card.childNodes];
  buttons()[1].click();
  assert.notDeepEqual(card.childNodes, outerKids);
  key("Enter");
  assert.equal(await inner, true);
  await tick();
  assert.equal(saved, 0, "the hidden dialog's Save was not pressed");
  assert.deepEqual(card.childNodes, outerKids, "the outer dialog is back");
  assert.equal(box.hidden, false);
  buttons()[2].click();
  assert.equal(await outer, "saved");
  assert.equal(saved, 1);
});

await test("a double-click runs a button's work once, and Cancel still works while it runs", async () => {
  let runs = 0, finish;
  const d = simple("Save", [{ label: "Save", kind: "primary", value: "saved", onClick: () => { runs++; return new Promise(r => { finish = r; }); } }]);
  buttons()[1].click(); buttons()[1].click();
  assert.equal(runs, 1);
  buttons()[0].click();
  assert.equal(await d, undefined, "Cancel answered while Save was running");
  finish(); await tick();
  assert.equal(box.hidden, true, "the late Save does not reopen or hide anything");
});

await test("the approval timers' Escape (not typed by the user) closes every open dialog", async () => {
  const a = simple("A"), b = simple("B");
  key("Escape", false);
  assert.equal(await a, undefined); assert.equal(await b, undefined);
});

await test("a typed Escape closes only the dialog on top", async () => {
  let aDone = false;
  const a = simple("A"); a.then(() => { aDone = true; });
  const b = simple("B");
  key("Escape"); assert.equal(await b, undefined); await tick();
  assert.equal(aDone, false); assert.equal(box.hidden, false);
  key("Escape"); await a;
});

await test("closing a hidden dialog leaves the one on top showing", async () => {
  let closeA;
  const a = modal({ title: "A", body: close => { closeA = close; return h("p"); }, actions: [{ label: "Close" }] });
  const b = simple("B");
  const bKids = [...card.childNodes];
  closeA("x");
  assert.equal(await a, "x");
  assert.deepEqual(card.childNodes, bKids); assert.equal(box.hidden, false);
  key("Escape"); await b;
});

console.log(`\n${passed} tests passed`);
