import type { APIRoute } from "astro";
import { full } from "../lib/llms";

export const GET: APIRoute = async ({ site }) =>
  new Response(await full(site!), { headers: { "Content-Type": "text/plain; charset=utf-8" } });
