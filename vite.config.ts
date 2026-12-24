import { defineConfig } from "vite";
import { cloudflare } from "@cloudflare/vite-plugin";

/**
 * Vite configuration delegating Cloudflare Workers bundling for `vichar-api`
 * to `@cloudflare/vite-plugin`, consumed automatically by `cf dev` and `cf deploy`.
 */
export default defineConfig({
  plugins: [cloudflare()],
});
