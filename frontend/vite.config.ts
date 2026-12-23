import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// where `npm run dev` forwards API requests to
const backend = "http://127.0.0.1:8080";

export default defineConfig({
    plugins: [react()],
    server: {
        proxy: Object.fromEntries(
            ["/api", "/public/api", "/public/docs", "/public/healthz", "/openapi.json"].map((path) => [path, backend]),
        ),
    },
    build: {
        // Ant Design alone is above the default limit
        chunkSizeWarningLimit: 1500,
    },
});
