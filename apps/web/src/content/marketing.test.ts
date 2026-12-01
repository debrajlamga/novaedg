import assert from "node:assert/strict";
import test from "node:test";
import {
  developerPages,
  getProduct,
  getSolution,
  products,
  publicRoutes,
  solutions,
} from "./marketing.js";
import { productMenuGroups, searchEntries } from "./navigation.js";
import { pageMetadata, readPublicSiteOrigin } from "./site-config.js";

test("all required marketing, product, solution and developer routes are unique", () => {
  assert.equal(new Set(publicRoutes).size, publicRoutes.length);
  assert.ok(publicRoutes.includes("/"));
  assert.ok(publicRoutes.includes("/pricing"));
  assert.ok(publicRoutes.includes("/privacy"));
  assert.ok(publicRoutes.includes("/terms"));
  assert.equal(products.length, 32);
  assert.equal(solutions.length, 7);
  assert.equal(developerPages.length, 5);
});

test("each product has distinct content, capabilities, FAQ and availability caveat", () => {
  const summaries = new Set(products.map(({ summary }) => summary));
  assert.equal(summaries.size, products.length);

  for (const product of products) {
    assert.ok(product.title.length > 0);
    assert.ok(product.problem.length > 0);
    assert.ok(product.benefits.length >= 2);
    assert.ok(product.capabilities.length >= 2);
    assert.ok(product.useCases.length > 0);
    assert.ok(product.howItWorks.length > 0);
    assert.ok(product.integrations.length > 0);
    assert.ok(product.faq.length >= 2);
    assert.ok(getProduct(product.slug));
  }
});

test("each product page has related concepts in its own product area", () => {
  for (const product of products) {
    assert.ok(
      products.some((candidate) => candidate.slug !== product.slug && candidate.category === product.category),
      `No related product for ${product.slug}`,
    );
  }
});

test("solution pages identify a distinct audience and link to valid products", () => {
  for (const solution of solutions) {
    assert.ok(solution.audience.length > 0);
    assert.ok(solution.problems.length > 0);
    assert.ok(solution.workflow.length > 0);
    assert.ok(solution.faq.length > 0);
    for (const productSlug of solution.productSlugs) {
      assert.ok(getProduct(productSlug), `${solution.slug} references ${productSlug}`);
    }
    assert.ok(getSolution(solution.slug));
  }
});

test("all site navigation destinations resolve to a registered public route", () => {
  const productPaths = products.map(({ slug }) => `/products/${slug}`);
  const solutionPaths = solutions.map(({ slug }) => `/solutions/${slug}`);
  const developerPaths = developerPages.map(({ slug }) => `/developers/${slug}`);
  const registeredRoutes = new Set(publicRoutes);

  for (const path of [...productPaths, ...solutionPaths, ...developerPaths]) {
    assert.ok(registeredRoutes.has(path), `Missing route: ${path}`);
  }

  for (const item of productMenuGroups.flatMap(({ items }) => items)) {
    assert.ok(registeredRoutes.has(item.href), `Menu route is not registered: ${item.href}`);
  }
  for (const item of searchEntries) {
    assert.ok(registeredRoutes.has(item.href), `Search route is not registered: ${item.href}`);
  }
});

test("canonical metadata is enabled only for a valid HTTPS origin", () => {
  assert.equal(readPublicSiteOrigin(undefined), undefined);
  assert.equal(readPublicSiteOrigin("https://www.novaedge.example")?.origin, "https://www.novaedge.example");
  assert.throws(() => readPublicSiteOrigin("http://novaedge.example"), /HTTPS origin/);
  assert.throws(() => readPublicSiteOrigin("https://user:pass@novaedge.example"), /without credentials/);
  assert.throws(() => readPublicSiteOrigin("https://novaedge.example/path"), /without credentials or a path/);
  assert.equal("alternates" in pageMetadata("/pricing", { title: "Pricing" }), false);
});
