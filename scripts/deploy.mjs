// Copies what a deployment needs from the release build into ./deploy.
//   node scripts/deploy.mjs          the app and sshctl           -> deploy/                (npm run build)
//   node scripts/deploy.mjs bundle   the installers Tauri made    -> deploy/installers/     (npm run bundle)
// Each mode replaces only its own files, so one does not delete the other's output.
import { rmSync, mkdirSync, copyFileSync, existsSync, readdirSync } from "node:fs";
const ext = process.platform === "win32" ? ".exe" : "";
const release = "src-tauri/target/release";
const fail = m => { console.error(m); process.exit(1); };

if (process.argv[2] === "bundle") {
  const kinds = [["msi", ".msi"], ["nsis", ".exe"], ["dmg", ".dmg"], ["deb", ".deb"], ["rpm", ".rpm"], ["appimage", ".AppImage"]];
  // Clear the old installers one file at a time and never the folder itself: OneDrive or Explorer often holds the folder open on
  // Windows (EPERM), and a file that cannot be removed now is simply overwritten or left behind.
  mkdirSync("deploy/installers", { recursive: true });
  for (const f of readdirSync("deploy/installers")) {
    try { rmSync(`deploy/installers/${f}`, { force: true, maxRetries: 3, retryDelay: 300 }); }
    catch (e) { console.warn(`could not remove old deploy/installers/${f} (${e.code}); leaving it`); }
  }
  const copied = [];
  for (const [dir, suffix] of kinds) {
    const from = `${release}/bundle/${dir}`;
    if (!existsSync(from)) continue;
    for (const f of readdirSync(from).filter(f => f.endsWith(suffix))) { copyFileSync(`${from}/${f}`, `deploy/installers/${f}`); copied.push(f); }
  }
  if (!copied.length) fail(`no installers found under ${release}/bundle: did the bundle step run?`);
  console.log(`deploy/installers/ ready:\n  ${copied.join("\n  ")}`);
} else {
  const files = ["smart-ssh-console", "sshctl"].map(n => n + ext); // keep sshctl beside the app: its terminals look for it there
  mkdirSync("deploy", { recursive: true });
  for (const f of files) {
    const src = `${release}/${f}`;
    if (!existsSync(src)) fail(`missing ${src}: the build did not produce it`);
    rmSync(`deploy/${f}`, { force: true });
    copyFileSync(src, `deploy/${f}`);
  }
  console.log(`deploy/ ready: ${files.join(", ")}`);
}
