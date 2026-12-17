import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const roots = ["src", "public", "tests", "fixtures", "scripts"];
const problems = [];
const secretPatterns = [
  /ghp_[A-Za-z0-9]{20,}/, /github_pat_[A-Za-z0-9_]{20,}/, /sk-[A-Za-z0-9]{20,}/,
  /AKIA[0-9A-Z]{16}/, /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path);
    else if (/\.(ts|js|mjs|html|css|json|md)$/.test(name)) {
      const text = readFileSync(path, "utf8");
      if (text.includes("\t") && path.endsWith(".ts")) problems.push(`${path}: tab indentation`);
      if (/TODO|FIXME|XXX/.test(text) && !path.includes("lint.mjs")) problems.push(`${path}: TODO/FIXME marker`);
      for (const re of secretPatterns) {
        if (re.test(text) && !path.includes("lint.mjs") && !path.startsWith("tests/") && !path.startsWith("fixtures/")) problems.push(`${path}: possible secret matching ${re}`);
      }
      if (!text.endsWith("\n")) problems.push(`${path}: missing final newline`);
    }
  }
}
for (const root of roots) {
  try { walk(root); } catch { /* module not built yet */ }
}
// The GitHub Pages demo in docs/ must stay identical to public/.
for (const file of ["index.html", "app.js", "styles.css", "demo-api.js"]) {
  try {
    if (readFileSync(`public/${file}`, "utf8") !== readFileSync(`docs/${file}`, "utf8")) {
      problems.push(`docs/${file} is out of sync with public/${file} - run npm run sync-demo`);
    }
  } catch {
    problems.push(`docs/${file} is missing - run npm run sync-demo`);
  }
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log("lint: ok");
