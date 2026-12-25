import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// where `npm run dev` forwards API requests to
const backend = "http://127.0.0.1:8080";

// the panel, or with `--mode portal` the extranet's pages: two separate applications, because the portal faces the Internet
export default defineConfig(({mode}) => ({
    root: mode === "portal" ? "portal" : ".",
    // relative to root
    publicDir: mode === "portal" ? "../public" : "public",
    plugins: [react()],
    server: {
        proxy: Object.fromEntries(
            ["/api", "/public/api", "/public/docs", "/public/healthz", "/openapi.json"].map((path) => [path, backend]),
        ),
    },
    build: {
        outDir: mode === "portal" ? "../dist/portal" : "dist/panel",
        emptyOutDir: true,
        // Ant Design alone is above the default limit
        chunkSizeWarningLimit: 1500,
    },
}));
