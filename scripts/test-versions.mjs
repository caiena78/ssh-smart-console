// The version is written in three files; they must agree, and a release tag must name it. Run: node scripts/test-versions.mjs
// CI runs this in the test job, which the release waits for, so a tag that does not match Cargo.toml makes no release.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = p => readFileSync(new URL("../" + p, import.meta.url), "utf8");

const cargo = /^\[package\][^[]*?^version\s*=\s*"([^"]+)"/m.exec(read("src-tauri/Cargo.toml"))?.[1];
assert.ok(cargo, "no [package] version in src-tauri/Cargo.toml");
assert.equal(JSON.parse(read("package.json")).version, cargo, "package.json version differs from src-tauri/Cargo.toml");
const lock = JSON.parse(read("package-lock.json"));
assert.equal(lock.version, cargo, "package-lock.json version differs from src-tauri/Cargo.toml (run npm install after changing package.json)");
assert.equal(lock.packages?.[""]?.version, cargo, "package-lock.json packages[\"\"].version differs from src-tauri/Cargo.toml");
console.log("ok - Cargo.toml, package.json and package-lock.json all say", cargo);

const ref = process.env.GITHUB_REF || "";
if (ref.startsWith("refs/tags/v")) {
  assert.equal(ref.slice("refs/tags/".length), "v" + cargo, `the tag ${ref} does not match the version ${cargo} in src-tauri/Cargo.toml`);
  console.log("ok - the tag matches");
}
