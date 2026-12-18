import { defineConfig } from "astro/config";
import mdx from "@astrojs/mdx";
import sitemap from "@astrojs/sitemap";
import codeTheme from "./src/styles/code-theme.json" with { type: "json" };

export default defineConfig({
  site: "https://alissonpelizaro.github.io",
  base: "/shorbreak",
  trailingSlash: "always",
  integrations: [mdx(), sitemap()],
  markdown: {
    shikiConfig: { theme: codeTheme, wrap: false },
  },
});
