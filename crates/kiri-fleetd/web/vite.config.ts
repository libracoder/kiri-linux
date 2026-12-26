import react from "@vitejs/plugin-react-swc";
import { defineConfig, type ProxyOptions } from "vite";

// The controller this console talks to while developing. Override with KIRI_FLEETD=http://host:port.
const target = process.env.KIRI_FLEETD ?? "http://127.0.0.1:4396";

const proxy: Record<string, ProxyOptions> = {
  "/api": { target, changeOrigin: true, ws: true },
  "/console": { target, changeOrigin: true, ws: true },
  "/netboot": { target, changeOrigin: true },
};

// The same policy the controller sends with its pages, so `npm run preview` fails where the real thing would.
const csp = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'";

export default defineConfig({
  base: "./",
  plugins: [react()],
  server: { port: 5173, proxy },
  preview: { port: 4173, proxy, headers: { "Content-Security-Policy": csp } },
  build: {
    outDir: "dist",
    assetsDir: "assets",
    // The controller's Content-Security-Policy allows fonts from its own address only, so never inline them.
    assetsInlineLimit: 0,
    rollupOptions: {
      output: {
        manualChunks(id: string) {
          if (/node_modules\/(react|react-dom|scheduler)\//.test(id)) return "react";
          if (id.includes("@phosphor-icons")) return "icons";
          return undefined;
        },
      },
    },
  },
});
