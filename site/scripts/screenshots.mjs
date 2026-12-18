// Renders real shorbreak output to PNG for the site and README.
// Requires Go and Google Chrome. Usage: npm run shots
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync, existsSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

const root = resolve(import.meta.dirname, "../..");
const out = resolve(import.meta.dirname, "../public/shots");
const work = join(tmpdir(), "shorbreak-shots");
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

const bin = join(work, "shorbreak");
// Pin the version shown in the images; a local build would print a VCS pseudo-version.
const version = process.env.SHORBREAK_VERSION ?? "0.2.0";
execFileSync("go", ["build", "-ldflags", `-X github.com/alissonpelizaro/shorbreak/internal/version.Version=${version}`, "-o", bin, "./cmd/shorbreak"], { cwd: root, stdio: "inherit" });

const fontDir = resolve(import.meta.dirname, "../node_modules/@fontsource/ibm-plex-mono/files");
const font = (weight) => `file://${join(fontDir, `ibm-plex-mono-latin-${weight}-normal.woff2`)}`;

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
@font-face{font-family:Mono;src:url(${font(400)});font-weight:400}
@font-face{font-family:Mono;src:url(${font(500)});font-weight:500}
@font-face{font-family:Mono;src:url(${font(600)});font-weight:600}
@font-face{font-family:Mono;src:url(${font(700)});font-weight:700}
html,body{margin:0;background:transparent}
.win{margin:18px;background:#08162f;color:#dbe5f7;border:1.5px solid #0b1f44;box-shadow:0 18px 40px -18px rgba(8,22,47,.55)}
.bar{display:flex;align-items:center;gap:12px;padding:11px 16px;border-bottom:1px solid #1d3159;background:#0c1d3d;font:600 11px/1 Mono,monospace;letter-spacing:.08em;color:#8ea3c8;text-transform:uppercase}
.bar i{width:14px;height:14px;border:1.5px solid #8ea3c8;border-radius:50%;display:inline-block;background:linear-gradient(#8ea3c8,#8ea3c8) center/100% 1.5px no-repeat}
.bar span:last-child{margin-left:auto}
pre{margin:0;padding:16px 20px 20px;font:400 12.4px/21px Mono,monospace;white-space:pre}
.cmd{color:#fff}.cmd b{color:#7fe3c6;font-weight:600}
.b{font-weight:700}.dim{color:#6f86ad}.green{color:#5fe0a0}.amber{color:#ffc861}.cyan{color:#7fb4ff}.red{color:#ff5c6c}.white{color:#fff}.onred{background:#e5112b;color:#fff;padding:0 2px}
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

terminal("scan", "records-service — scan", `shorbreak scan ${ex} --limit 12`, run(["scan", ex, "--limit", "12"]));
terminal("scan-verbose", "records-service — scan -v", `shorbreak scan ${ex} -v --limit 4`, run(["scan", ex, "-v", "--limit", "4"]));
terminal("fix", "records-service — fix (dry run)", `shorbreak fix ${ex}`, run(["fix", ex]));

// Probe local demo endpoints (examples/demo-endpoints), never third parties.
const demo = join(work, "demo-endpoints");
execFileSync("go", ["build", "-o", demo, "./examples/demo-endpoints"], { cwd: root, stdio: "inherit" });
const server = spawn(demo, [], { stdio: "ignore" });
await new Promise((r) => setTimeout(r, 800));
try {
  terminal("probe", "probe — demo endpoints", "shorbreak probe tls localhost:8443 localhost:8444",
    run(["probe", "tls", "localhost:8443", "localhost:8444"], { cwd: work }));
} finally {
  server.kill();
}

// HTML report, rendered by the real report template.
const report = join(work, "shorbreak-report.html");
run(["scan", ex, "--format", "html", "-o", report]);
shoot(report, join(out, "report.png"), 1360, 1640);
