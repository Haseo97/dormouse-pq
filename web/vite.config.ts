import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";

function loadVercelSecurityHeaders(): Record<string, string> {
  const vercelJsonPath = path.resolve(__dirname, "../vercel.json");
  const parsed = JSON.parse(fs.readFileSync(vercelJsonPath, "utf8")) as {
    headers?: Array<{ source: string; headers: Array<{ key: string; value: string }> }>;
  };
  const rule = parsed.headers?.find((h) => h.source === "/(.*)");
  const out: Record<string, string> = {};
  for (const h of rule?.headers ?? []) {
    out[h.key] = h.value;
  }
  return out;
}

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@client": path.resolve(__dirname, "../client/src"),
      "@demo": path.resolve(__dirname, "../demo"),
    },
  },
  server: {
    fs: {
      allow: [path.resolve(__dirname, "..")],
    },
  },
  build: {
    // Keep all self-hosted font assets as external files so strict `font-src 'self'` CSP never blocks data: URLs.
    assetsInlineLimit: 0,
  },
  preview: {
    headers: loadVercelSecurityHeaders(),
  },
  define: {
    global: "globalThis",
  },
});
