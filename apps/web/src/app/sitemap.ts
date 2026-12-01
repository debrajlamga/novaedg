import type { MetadataRoute } from "next";
import { publicRoutes } from "@/content/marketing";
import { publicSiteOrigin } from "@/content/site-config";

export default function sitemap(): MetadataRoute.Sitemap {
  if (!publicSiteOrigin) return [];
  const excludedRoutes = ["/login", "/signup", "/privacy", "/terms", "/blog"];
  const indexableRoutes = publicRoutes.filter((route) => !excludedRoutes.includes(route));
  return indexableRoutes.map((route) => ({
    url: new URL(route, publicSiteOrigin).toString(),
    changeFrequency: "monthly",
    priority: route === "/" ? 1 : route.split("/").length > 2 ? 0.6 : 0.7,
  }));
}
