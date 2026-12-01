import type { Metadata } from "next";
import { SolutionIndex } from "@/components/solution-page";
import { solutions } from "@/content/marketing";
import { pageMetadata } from "@/content/site-config";

export const metadata: Metadata = pageMetadata("/solutions", {
  title: "Solutions",
  description: "Explore audience-specific infrastructure blueprints for startups, enterprise, commerce, SaaS, security and performance teams.",
});

export default function SolutionsIndexPage() {
  return <SolutionIndex solutions={solutions} />;
}
