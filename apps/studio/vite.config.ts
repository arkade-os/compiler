import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig(({ mode }) => ({
  base: "./",
  plugins: [react(), tailwindcss()],
  build: {
    license: { fileName: "LICENSES.md" },
    ...(mode === "playground" ? {
      outDir: "dist-playground",
      rolldownOptions: {
        input: fileURLToPath(new URL("./src/playground.tsx", import.meta.url)),
        preserveEntrySignatures: "strict",
        output: { entryFileNames: "studio.js" },
      },
    } : {}),
  },
  worker: { format: "es" },
  server: {
    fs: { allow: [fileURLToPath(new URL("../..", import.meta.url))] },
  },
}));
