// Tests for how ui/macros.js strips and colors device output (escape sequences a device sends). Run: node scripts/test-output-tap.mjs
// shortcut: macros.js is a page script, so this cuts the pieces it needs out of it; upgrade if they start using more of the page.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const src = readFileSync(new URL("../ui/macros.js", import.meta.url), "utf8");
const ANSI = new Function(src.slice(src.indexOf("  const ANSI ="), src.indexOf("  const pause =")) + "; return ANSI;")();
const code = src.slice(src.indexOf("  const COLORS ="), src.indexOf("  // ---- auto-login rules"));
const highlight = new Function("settings", "decoders", code + "; return highlight;")({}, new Map());
const enc = s => new TextEncoder().encode(s), dec = b => new TextDecoder().decode(b);
let passed = 0;
const test = (name, fn) => { fn(); passed++; console.log("ok -", name); };

test("text between two OSC sequences is kept (an auto-login prompt there is seen)", () => {
  assert.equal("\x1b]0;title\x1b\\Password: \x1b]0;t2\x07".replace(ANSI, ""), "Password: ");
});
test("colors, charset switches and OSC with BEL are removed", () => {
  assert.equal("\x1b[1;31mdown\x1b[0m \x1b(Bok\x1b]8;;https://x\x07link\x1b]8;;\x07".replace(ANSI, ""), "down oklink");
});
test("many unterminated OSC starts do not hang the window", () => {
  const evil = "\x1b]".repeat(40000) + "x";
  const t = Date.now();
  evil.replace(ANSI, "");
  dec(highlight(1, enc(evil)));
  assert.ok(Date.now() - t < 1000, "linear, not quadratic");
});
test("a keyword inside an OSC is not colored, the one after it is", () => {
  const out = dec(highlight(2, enc("\x1b]0;link down\x1b\\ port down")));
  assert.equal(out, "\x1b]0;link down\x1b\\ port \x1b[1;31mdown\x1b[22;39m");
});
console.log(`\n${passed} tests passed`);
