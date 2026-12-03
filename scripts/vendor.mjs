// Copy xterm UMD bundles next to index.html so no bundler is needed.
import { copyFileSync, mkdirSync } from "node:fs";
mkdirSync("ui/vendor", { recursive: true });
const n = "node_modules/@xterm/";
copyFileSync(n + "xterm/lib/xterm.js", "ui/vendor/xterm.js");
copyFileSync(n + "xterm/css/xterm.css", "ui/vendor/xterm.css");
copyFileSync(n + "addon-fit/lib/addon-fit.js", "ui/vendor/addon-fit.js");
copyFileSync(n + "addon-search/lib/addon-search.js", "ui/vendor/addon-search.js");
