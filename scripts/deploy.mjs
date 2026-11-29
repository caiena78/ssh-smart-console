// Copies what a deployment needs from the release build into ./deploy (emptied first, so nothing stale stays).
import { rmSync, mkdirSync, copyFileSync, existsSync } from "node:fs";
const ext = process.platform === "win32" ? ".exe" : "";
const files = ["smart-ssh-console", "sshctl"].map(n => n + ext); // keep sshctl beside the app: its terminals look for it there
rmSync("deploy", { recursive: true, force: true });
mkdirSync("deploy");
for (const f of files) {
  const src = `src-tauri/target/release/${f}`;
  if (!existsSync(src)) { console.error(`missing ${src}: the build did not produce it`); process.exit(1); }
  copyFileSync(src, `deploy/${f}`);
}
console.log(`deploy/ ready: ${files.join(", ")}`);
