import type { Metadata, Viewport } from "next";
import { SiteShell } from "@/components/site-shell";
import { publicSiteOrigin } from "@/content/site-config";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "NOVAEDGE — Infrastructure, made more understandable",
    template: "%s · NOVAEDGE",
  },
  description: "An independent cloud infrastructure project. Explore the NOVAEDGE product blueprint and see what is planned, not yet available.",
  applicationName: "NOVAEDGE",
  ...(publicSiteOrigin ? {
    metadataBase: publicSiteOrigin,
  } : {}),
  openGraph: {
    type: "website",
    siteName: "NOVAEDGE",
    title: "NOVAEDGE — Infrastructure, made more understandable",
    description: "An independent cloud infrastructure project, built with clear boundaries between planned and live services.",
  },
  twitter: {
    card: "summary_large_image",
    title: "NOVAEDGE — Infrastructure, made more understandable",
    description: "Explore an original cloud infrastructure product blueprint.",
  },
  robots: { index: true, follow: true },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: "#111827",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html data-scroll-behavior="smooth" lang="en">
      <body>
        <SiteShell>{children}</SiteShell>
      </body>
    </html>
  );
}
