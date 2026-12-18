import { getCollection, type CollectionEntry } from "astro:content";

export type Post = CollectionEntry<"blog">;

export const authors = {
  "alisson-pelizaro": {
    name: "Alisson Pelizaro",
    url: "https://www.linkedin.com/in/alisson-pelizaro/",
    role: "Creator and maintainer of Shorbreak",
    bio: "Alisson Pelizaro created Shorbreak, the open-source scanner that inventories quantum-vulnerable cryptography in code, dependencies, certificates, configuration and live endpoints, and helps teams migrate it to NIST's post-quantum standards.",
  },
} as const;

export type AuthorId = keyof typeof authors;

export function author(id: string) {
  return authors[id as AuthorId] ?? authors["alisson-pelizaro"];
}

export function postHref(id: string): string {
  return `${import.meta.env.BASE_URL}blog/${id}/`;
}

/** Newest first; posts from the same day keep their register order. */
export async function allPosts(): Promise<Post[]> {
  const posts = await getCollection("blog");
  return posts.sort((a, b) => b.data.date.getTime() - a.data.date.getTime() || a.data.order - b.data.order);
}

/** Register number shown on the post, e.g. "B-03". */
export function sheet(post: Post): string {
  return `B-${String(post.data.order).padStart(2, "0")}`;
}

export function readingMinutes(post: Post): number {
  const words = (post.body ?? "").replace(/```[\s\S]*?```/g, " ").split(/\s+/).filter(Boolean).length;
  return Math.max(1, Math.round(words / 230));
}

export function formatDate(d: Date): string {
  return d.toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });
}

/** Posts that share the most tags with this one. */
export function related(post: Post, posts: Post[], n = 3): Post[] {
  const tags = new Set(post.data.tags);
  return posts
    .filter((p) => p.id !== post.id)
    .map((p) => ({ p, score: p.data.tags.filter((t) => tags.has(t)).length }))
    .sort((a, b) => b.score - a.score || a.p.data.order - b.p.data.order)
    .slice(0, n)
    .map((x) => x.p);
}
