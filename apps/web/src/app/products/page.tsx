import type { Metadata } from "next";
import { ProductIndex } from "@/components/product-page";
import { products } from "@/content/marketing";
import { pageMetadata } from "@/content/site-config";

export const metadata: Metadata = pageMetadata("/products", {
  title: "Products",
  description: "Explore planned NOVAEDGE infrastructure products across traffic, security, developer tools, data and Zero Trust.",
});

export default function ProductsIndexPage() {
  return <ProductIndex products={products} />;
}
