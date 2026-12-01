import type { MetadataRoute } from "next";
import { publicSiteOrigin } from "@/content/site-config";

export default function robots(): MetadataRoute.Robots {
  return {
    rules: { userAgent: "*", allow: "/" },
    ...(publicSiteOrigin ? { sitemap: new URL("/sitemap.xml", publicSiteOrigin).toString() } : {}),
  };
}
