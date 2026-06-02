import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// For local dev, point /api at a deployed CloudFront URL without editing this
// file: set DEV_API_PROXY to your distribution domain, e.g.
//   DEV_API_PROXY=https://dXXXXXXXX.cloudfront.net npm run dev --prefix frontend
// When unset, no proxy is configured (the build output is served by CloudFront
// in production, so a proxy is only needed for the Vite dev server).
const apiProxyTarget = process.env.DEV_API_PROXY;

export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist" },
  server: {
    proxy: apiProxyTarget
      ? { "/api": { target: apiProxyTarget, changeOrigin: true } }
      : undefined,
  },
});
