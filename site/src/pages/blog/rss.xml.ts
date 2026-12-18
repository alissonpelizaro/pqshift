import type { APIRoute } from "astro";
import { allPosts, author, postHref } from "../../lib/blog";

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export const GET: APIRoute = async ({ site }) => {
  const base = import.meta.env.BASE_URL;
  const home = new URL(`${base}blog/`, site).href;
  const posts = await allPosts();
  const items = posts.map((p) => {
    const url = new URL(postHref(p.id), site).href;
    const img = new URL(`${base}${p.data.image.src.replace(/^\//, "")}`, site).href;
    return `    <item>
      <title>${esc(p.data.title)}</title>
      <link>${url}</link>
      <guid isPermaLink="true">${url}</guid>
      <pubDate>${p.data.date.toUTCString()}</pubDate>
      <dc:creator>${esc(author(p.data.author).name)}</dc:creator>
      <description>${esc(p.data.description)}</description>
${p.data.tags.map((t) => `      <category>${esc(t)}</category>`).join("\n")}
      <enclosure url="${img}" type="image/jpeg" length="0" />
    </item>`;
  });
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>Shorbreak field notes</title>
    <link>${home}</link>
    <atom:link href="${new URL(`${base}blog/rss.xml`, site).href}" rel="self" type="application/rss+xml" />
    <description>Notes on the post-quantum cryptography migration from the Shorbreak project.</description>
    <language>en</language>
    <lastBuildDate>${(posts[0]?.data.date ?? new Date()).toUTCString()}</lastBuildDate>
${items.join("\n")}
  </channel>
</rss>
`;
  return new Response(xml, { headers: { "Content-Type": "application/rss+xml; charset=utf-8" } });
};
