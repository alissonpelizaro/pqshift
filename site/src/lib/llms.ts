// Shared text for /llms.txt and /llms-full.txt (https://llmstxt.org): a plain-markdown
// map of the site for language models and other tools that read sites as text.
import { getCollection } from "astro:content";
import { sections } from "../content.config";
import { allPosts, author, postHref } from "./blog";
import { docHref } from "./docs";

export const summary = `# Shorbreak

> Shorbreak is an open-source (Apache-2.0) command-line scanner and GitHub Action that inventories the cryptography a quantum computer will break (RSA, Diffie-Hellman, ECDH, ECDSA, EdDSA and friends) across source code, dependencies, certificates and keys, configuration files and live TLS/SSH endpoints. It ranks every finding by the data it protects using Mosca's inequality, maps it to the NIST IR 8547 and CNSA 2.0 deadlines, proposes hybrid post-quantum fixes (X25519MLKEM768, mlkem768x25519-sha256), and exports a CycloneDX 1.6 CBOM and SARIF 2.1.0. It runs offline as a single static Go binary and sends no telemetry.

Key facts:

- Install: \`go install github.com/alissonpelizaro/shorbreak/cmd/shorbreak@latest\`, or download a release binary.
- Main commands: \`shorbreak scan\`, \`shorbreak probe tls|ssh\`, \`shorbreak fix\`, \`shorbreak baseline\`, \`shorbreak diff\`, \`shorbreak init\`.
- Engines: source code (Go syntax tree plus rules for Python, Java, Kotlin, Scala, JavaScript, TypeScript, C, C++, C#), dependency manifests and lock files, certificates and keys, configuration (nginx, Apache, HAProxy, OpenSSH, OpenVPN, strongSwan, WireGuard, Terraform, cert-manager), live endpoints.
- Profiles: \`nist-ir-8547\` (default) and \`cnsa-2.0\`. Finding categories PQS000 to PQS011.
- Source: https://github.com/alissonpelizaro/shorbreak
`;

export async function index(site: URL): Promise<string> {
  const docs = await getCollection("docs");
  const abs = (p: string) => new URL(p, site).href;
  const out = [summary];
  for (const s of sections) {
    const items = docs.filter((d) => d.data.section === s).sort((a, b) => a.data.order - b.data.order);
    out.push(`## Manual: ${s}\n\n${items.map((d) => `- [${d.data.title}](${abs(docHref(d.id))}): ${d.data.description}`).join("\n")}\n`);
  }
  const posts = await allPosts();
  out.push(`## Field notes (blog)\n\n${posts.map((p) => `- [${p.data.title}](${abs(postHref(p.id))}): ${p.data.description} By ${author(p.data.author).name}.`).join("\n")}\n`);
  out.push(`## Optional\n\n- [Full text of the manual and the field notes](${abs(`${import.meta.env.BASE_URL}llms-full.txt`)})\n- [Source code](https://github.com/alissonpelizaro/shorbreak)\n- [Releases](https://github.com/alissonpelizaro/shorbreak/releases)\n`);
  return out.join("\n");
}

/** MDX bodies without imports and component tags, which mean nothing as text. */
function plain(body = ""): string {
  return body
    .replace(/^import .*$/gm, "")
    .replace(/<[A-Z][A-Za-z]*\b[^>]*\/>/g, "")
    .replace(/<\/?[A-Z][A-Za-z]*\b[^>]*>/g, "")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export async function full(site: URL): Promise<string> {
  const docs = await getCollection("docs");
  const abs = (p: string) => new URL(p, site).href;
  const out = [summary];
  for (const s of sections) {
    for (const d of docs.filter((x) => x.data.section === s).sort((a, b) => a.data.order - b.data.order)) {
      out.push(`---\n\n# ${d.data.title}\n\nSource: ${abs(docHref(d.id))}\n\n${d.data.description}\n\n${plain(d.body)}\n`);
    }
  }
  for (const p of await allPosts()) {
    out.push(`---\n\n# ${p.data.title}\n\nSource: ${abs(postHref(p.id))}\nAuthor: ${author(p.data.author).name} (${author(p.data.author).url})\nPublished: ${p.data.date.toISOString().slice(0, 10)}\n\n${p.data.description}\n\n${plain(p.body)}\n`);
  }
  return out.join("\n");
}
