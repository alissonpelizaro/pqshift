import type { APIRoute } from "astro";
import { index } from "../lib/llms";

export const GET: APIRoute = async ({ site }) =>
  new Response(await index(site!), { headers: { "Content-Type": "text/plain; charset=utf-8" } });
