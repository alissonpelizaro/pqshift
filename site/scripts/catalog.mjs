// Exports the CLI's own catalogs so the reference docs never drift from the
// binary. Run from site/: npm run catalog (needs Go).
import { execFileSync } from "node:child_process";
import { copyFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dirname, "../..");
const data = resolve(import.meta.dirname, "../src/data");
const cli = (...args) =>
  JSON.parse(execFileSync("go", ["run", "./cmd/shorbreak", ...args], { cwd: root, encoding: "utf8" }));

const out = {
  "rules.json": cli("rules", "--json"),
  "algorithms.json": cli("kb", "algorithms", "--json"),
  "libraries.json": cli("kb", "libraries", "--json"),
  "categories.json": cli("categories", "--json"),
  "profiles.json": cli("kb", "profiles", "--json"),
};
for (const [file, value] of Object.entries(out)) {
  writeFileSync(resolve(data, file), JSON.stringify(value, null, 2) + "\n");
  console.log("wrote", file);
}
copyFileSync(resolve(root, "bench/results.json"), resolve(data, "bench.json"));
console.log("wrote bench.json");
