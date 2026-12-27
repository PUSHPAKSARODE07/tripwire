import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath, URL } from "node:url";
import { defineConfig, loadEnv } from "vite";

export default defineConfig(({ mode, command }) => {
  const env = loadEnv(mode, process.cwd(), "VITE_");
  const api = env.VITE_API_URL ?? "";
  // A hosted build that points at localhost, or at plain http, would fail silently in the browser.
  if (command === "build" && process.env.CF_PAGES && !api.startsWith("https://")) {
    throw new Error("Set VITE_API_URL to the https:// address of the backend before building for Cloudflare Pages.");
  }
  return {
    plugins: [react(), tailwindcss()],
    resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
    server: { port: 5173, strictPort: true },
    build: { target: "es2022", sourcemap: false },
  };
});
