import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const backend = process.env.ORION_BACKEND || "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  // The backend serves this folder, so running ORION does not need Node.js.
  build: { outDir: "../backend/orion/web", emptyOutDir: true },
  server: { proxy: { "/api": backend, "/ws": { target: backend, ws: true } } },
});
