import type { NextConfig } from "next";

const distDir = process.env.NOVAEDGE_NEXT_DIST_DIR ?? ".next";
if (!/^\.next(?:-[a-z0-9-]+)?$/.test(distDir)) {
  throw new Error("NOVAEDGE_NEXT_DIST_DIR must be a .next-prefixed directory name");
}

const nextConfig: NextConfig = {
  distDir,
  poweredByHeader: false,
  output: "standalone",
  allowedDevOrigins: ["127.0.0.1", "localhost"],
  experimental: {
    cpus: 1,
  },
  async headers() {
    return [{
      source: "/:path*",
      headers: [
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "X-Frame-Options", value: "DENY" },
        { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
        { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
      ],
    }];
  },
};

export default nextConfig;
