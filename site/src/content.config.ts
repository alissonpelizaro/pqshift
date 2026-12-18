import { defineCollection } from "astro:content";
import { glob } from "astro/loaders";
import { z } from "astro/zod";

export const sections = ["Start", "Guides", "Concepts", "Reference", "Project"] as const;

const docs = defineCollection({
  loader: glob({ pattern: "**/*.{md,mdx}", base: "./src/content/docs" }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    section: z.enum(sections),
    order: z.number(),
    navTitle: z.string().optional(),
  }),
});

const blog = defineCollection({
  loader: glob({ pattern: "**/*.{md,mdx}", base: "./src/content/blog" }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    date: z.coerce.date(),
    updated: z.coerce.date().optional(),
    // position in the register; breaks ties between posts published on the same day
    order: z.number(),
    author: z.string().default("alisson-pelizaro"),
    tags: z.array(z.string()).min(1),
    image: z.object({
      src: z.string(),
      alt: z.string(),
      credit: z.string(),
      license: z.string(),
      licenseUrl: z.string().url().optional(),
      source: z.string().url(),
    }),
  }),
});

export const collections = { docs, blog };
