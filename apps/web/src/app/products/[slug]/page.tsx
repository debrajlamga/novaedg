import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ProductPage } from "@/components/product-page";
import { getProduct, products } from "@/content/marketing";
import { pageMetadata } from "@/content/site-config";

export function generateStaticParams() {
  return products.map(({ slug }) => ({ slug }));
}

export async function generateMetadata({ params }: {
  readonly params: Promise<{ readonly slug: string }>;
}): Promise<Metadata> {
  const { slug } = await params;
  const product = getProduct(slug);
  if (!product) return pageMetadata(`/products/${slug}`, { title: "Product not found" });

  return pageMetadata(`/products/${product.slug}`, {
    title: product.title,
    description: product.summary,
    openGraph: { title: `${product.title} · NOVAEDGE`, description: product.summary },
  });
}

export default async function ProductRoute({ params }: {
  readonly params: Promise<{ readonly slug: string }>;
}) {
  const { slug } = await params;
  const product = getProduct(slug);
  if (!product) notFound();
  return <ProductPage product={product} />;
}
