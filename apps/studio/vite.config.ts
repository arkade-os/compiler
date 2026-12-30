import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

export default defineConfig({
  base: "./",
  plugins: [tailwindcss()],
  resolve: { dedupe: ["zod"] },
  oxc: { jsx: { runtime: "automatic" } },
  build: {
    license: { fileName: "LICENSES.md" },
    outDir: "dist-playground",
    rolldownOptions: {
      input: fileURLToPath(new URL("./src/playground.tsx", import.meta.url)),
      preserveEntrySignatures: "strict",
      output: { entryFileNames: "studio.js" },
    },
  },
  worker: { format: "es" },
});
