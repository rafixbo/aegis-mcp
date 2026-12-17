// Copy the dashboard into docs/ so GitHub Pages can serve the static
// demo from main:/docs. Run after editing anything in public/.
import { copyFileSync } from "node:fs";

for (const file of ["index.html", "app.js", "styles.css", "demo-api.js"]) {
  copyFileSync(`public/${file}`, `docs/${file}`);
  console.log(`docs/${file} synced from public/${file}`);
}
