// Renders real pqshift output to PNG for the site and README.
// Requires Go and Google Chrome. Usage: npm run shots
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

const root = resolve(import.meta.dirname, "../..");
const out = resolve(import.meta.dirname, "../public/shots");
const work = join(tmpdir(), "pqshift-shots");
rmSync(work, { recursive: true, force: true });
mkdirSync(work, { recursive: true });
mkdirSync(out, { recursive: true });

const chrome = [
  process.env.CHROME,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
].find((p) => p && existsSync(p));
if (!chrome) throw new Error("Chrome not found; set CHROME=/path/to/chrome");

const bin = join(work, "pqshift");
execFileSync("go", ["build", "-o", bin, "./cmd/pqshift"], { cwd: root, stdio: "inherit" });

const fontDir = resolve(import.meta.dirname, "../node_modules/@fontsource-variable");
const font = (pkg, file) => `file://${join(fontDir, pkg, "files", file)}`;

function run(args, opts = {}) {
  const r = spawnSync(bin, args, {
    cwd: opts.cwd ?? root,
    env: { ...process.env, FORCE_COLOR: "1", NO_COLOR: "" },
    encoding: "utf8",
  });
  return (r.stdout + r.stderr).replace(/\s+$/, "");
}

const SGR = { 1: "b", 2: "dim", 32: "green", 33: "amber", 36: "cyan", 91: "red", 97: "white", 41: "onred" };
function ansiToHtml(text) {
  const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  let html = "", open = 0;
  for (const part of text.split(/(\x1b\[[0-9;]*m)/)) {
    const m = part.match(/^\x1b\[([0-9;]*)m$/);
    if (!m) { html += esc(part); continue; }
    const codes = m[1].split(";").filter(Boolean).map(Number);
    if (codes.length === 0 || codes.includes(0)) { html += "</span>".repeat(open); open = 0; continue; }
    html += `<span class="${codes.map((c) => SGR[c] ?? "").join(" ")}">`;
    open++;
  }
  return html + "</span>".repeat(open);
}

function terminal(name, title, command, output, width = 1240) {
  const lines = output.split("\n").length + 2;
  const height = Math.ceil(lines * 21 + 110);
  const html = `<!doctype html><meta charset="utf-8"><style>
@font-face{font-family:Mono;src:url(${font("martian-mono", "martian-mono-latin-wght-normal.woff2")});font-weight:100 800;font-stretch:75% 112.5%}
html,body{margin:0;background:transparent}
.win{margin:18px;background:#16150f;color:#e9e3d6;border:1px solid #2c2a22;box-shadow:0 18px 40px -18px rgba(22,21,15,.55)}
.bar{display:flex;align-items:center;gap:12px;padding:11px 16px;border-bottom:1px solid #2c2a22;font:500 11.5px/1 Mono,monospace;letter-spacing:.04em;color:#8d877a;text-transform:uppercase}
.bar i{width:9px;height:9px;background:#e5462c;display:inline-block}
.bar span:last-child{margin-left:auto}
pre{margin:0;padding:16px 20px 20px;font:400 12.6px/21px Mono,monospace;font-stretch:87.5%;white-space:pre}
.cmd{color:#e9e3d6}.cmd b{color:#e5462c;font-weight:600}
.b{font-weight:700}.dim{color:#8d877a}.green{color:#5cc9a4}.amber{color:#e8ad3f}.cyan{color:#86c7d8}.red{color:#ff6a4d}.white{color:#fff}.onred{background:#e5462c;color:#fff;padding:0 2px}
</style><div class="win"><div class="bar"><i></i><span>${title}</span><span>real output</span></div><pre><span class="cmd"><b>$</b> ${command}</span>
${ansiToHtml(output)}</pre></div>`;
  const file = join(work, `${name}.html`);
  writeFileSync(file, html);
  shoot(file, join(out, `${name}.png`), width + 36, height);
}

function shoot(file, png, w, h) {
  execFileSync(chrome, [
    "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=2",
    "--default-background-color=00000000", `--window-size=${w},${h}`, `--screenshot=${png}`, `file://${file}`,
  ], { stdio: "ignore" });
  console.log("wrote", png);
}

const ex = "examples/records-service";

terminal("scan", "records-service — scan", `pqshift scan ${ex} --limit 12`, run(["scan", ex, "--limit", "12"]));
terminal("scan-verbose", "records-service — scan -v", `pqshift scan ${ex} -v --limit 4`, run(["scan", ex, "-v", "--limit", "4"]));
terminal("fix", "records-service — fix (dry run)", `pqshift fix ${ex}`, run(["fix", ex]));

// Probe local demo endpoints (examples/demo-endpoints), never third parties.
const demo = join(work, "demo-endpoints");
execFileSync("go", ["build", "-o", demo, "./examples/demo-endpoints"], { cwd: root, stdio: "inherit" });
const server = spawn(demo, [], { stdio: "ignore" });
await new Promise((r) => setTimeout(r, 800));
try {
  terminal("probe", "probe — demo endpoints", "pqshift probe tls localhost:8443 localhost:8444",
    run(["probe", "tls", "localhost:8443", "localhost:8444"], { cwd: work }));
} finally {
  server.kill();
}

// HTML report, rendered by the real report template.
const report = join(work, "pqshift-report.html");
run(["scan", ex, "--format", "html", "-o", report]);
shoot(report, join(out, "report.png"), 1360, 1640);
