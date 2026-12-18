import { getCollection, type CollectionEntry } from "astro:content";
import { sections } from "../content.config";

export type Doc = CollectionEntry<"docs">;
export type NavItem = { doc: Doc; num: string; href: string };
export type NavSection = { name: string; num: number; items: NavItem[] };

export function docHref(id: string): string {
  const base = import.meta.env.BASE_URL;
  return id === "index" ? `${base}docs/` : `${base}docs/${id}/`;
}

export async function docNav(): Promise<NavSection[]> {
  const all: Doc[] = await getCollection("docs");
  return sections.map((name, i) => ({
    name,
    num: i + 1,
    items: all
      .filter((d) => d.data.section === name)
      .sort((a, b) => a.data.order - b.data.order)
      .map((doc, j) => ({ doc, num: `${i + 1}.${j + 1}`, href: docHref(doc.id) })),
  }));
}
