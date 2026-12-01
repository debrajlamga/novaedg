import type { Metadata } from "next";

const configuredSiteUrl = process.env.NEXT_PUBLIC_SITE_URL;

export function readPublicSiteOrigin(value: string | undefined): URL | undefined {
  if (!value) return undefined;

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("NEXT_PUBLIC_SITE_URL must be an absolute HTTPS origin");
  }

  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new Error("NEXT_PUBLIC_SITE_URL must be an HTTPS origin without credentials or a path");
  }

  return url;
}

export const publicSiteOrigin = readPublicSiteOrigin(configuredSiteUrl);

export function pageMetadata(path: string, metadata: Metadata = {}): Metadata {
  const title = typeof metadata.title === "string" ? metadata.title : undefined;
  const description = metadata.description;
  return {
    ...metadata,
    ...(title || description ? {
      openGraph: {
        ...(metadata.openGraph && typeof metadata.openGraph === "object" ? metadata.openGraph : {}),
        ...(title ? { title: `${title} · NOVAEDGE` } : {}),
        ...(description ? { description } : {}),
      },
      twitter: {
        ...(metadata.twitter && typeof metadata.twitter === "object" ? metadata.twitter : {}),
        ...(title ? { title: `${title} · NOVAEDGE` } : {}),
        ...(description ? { description } : {}),
      },
    } : {}),
    ...(publicSiteOrigin ? { alternates: { canonical: path } } : {}),
  };
}

