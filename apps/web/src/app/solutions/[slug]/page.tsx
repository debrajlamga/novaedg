import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { SolutionPage } from "@/components/solution-page";
import { getSolution, solutions } from "@/content/marketing";
import { pageMetadata } from "@/content/site-config";

export function generateStaticParams() {
  return solutions.map(({ slug }) => ({ slug }));
}

export async function generateMetadata({ params }: {
  readonly params: Promise<{ readonly slug: string }>;
}): Promise<Metadata> {
  const { slug } = await params;
  const solution = getSolution(slug);
  if (!solution) return pageMetadata(`/solutions/${slug}`, { title: "Solution not found" });

  return pageMetadata(`/solutions/${solution.slug}`, {
    title: solution.title,
    description: solution.summary,
    openGraph: { title: `${solution.title} · NOVAEDGE`, description: solution.summary },
  });
}

export default async function SolutionRoute({ params }: {
  readonly params: Promise<{ readonly slug: string }>;
}) {
  const { slug } = await params;
  const solution = getSolution(slug);
  if (!solution) notFound();
  return <SolutionPage solution={solution} />;
}
