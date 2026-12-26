import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  preview: {
    proxy: {
      "/api": "http://127.0.0.1:8765",
      "/health": "http://127.0.0.1:8765",
      "/v1": "http://127.0.0.1:8765",
      "/beta": "http://127.0.0.1:8765",
      "/metrics": "http://127.0.0.1:8765",
    },
  },
  server: {
    port: 5174,
    proxy: {
      "/api": "http://127.0.0.1:8765",
      "/health": "http://127.0.0.1:8765",
      "/v1": "http://127.0.0.1:8765",
      "/beta": "http://127.0.0.1:8765",
      "/metrics": "http://127.0.0.1:8765",
    },
  },
});
