export interface NavigationEntry {
  readonly label: string;
  readonly href: string;
}

export interface NavigationGroup {
  readonly title: string;
  readonly items: readonly NavigationEntry[];
}

const productTitles = [
  ["dns", "DNS management"],
  ["cdn", "Content delivery"],
  ["application-security", "Application security"],
  ["ddos-protection", "DDoS readiness"],
  ["waf", "Web application firewall"],
  ["bot-protection", "Bot controls"],
  ["rate-limiting", "Rate limiting"],
  ["zero-trust", "Zero Trust access"],
  ["tunnels", "Private tunnels"],
  ["workers", "Workers"],
  ["edge-computing", "Edge computing"],
  ["pages", "Pages"],
  ["hosting", "Application hosting"],
  ["object-storage", "Object storage"],
  ["database", "Managed databases"],
  ["ai-gateway", "AI gateway"],
  ["ai-platform", "AI platform"],
  ["load-balancing", "Load balancing"],
  ["email-security", "Email security"],
  ["email-routing", "Email routing"],
  ["image-optimization", "Image optimization"],
  ["video-streaming", "Video streaming"],
  ["browser-rendering", "Browser rendering"],
  ["waiting-room", "Virtual waiting room"],
  ["api-security", "API security"],
  ["cache", "Cache controls"],
  ["network", "Network services"],
  ["firewall", "Firewall policies"],
  ["access", "Private application access"],
  ["identity", "Identity integrations"],
  ["device-security", "Device security"],
  ["vector-search", "Vector search"],
] as const;

const bySlug = new Map<string, NavigationEntry>(
  productTitles.map(([slug, label]): [string, NavigationEntry] => [
    slug,
    { label, href: `/products/${slug}` },
  ]),
);

function entriesFor(slugs: readonly string[]): readonly NavigationEntry[] {
  return slugs.map((slug) => {
    const entry = bySlug.get(slug);
    if (!entry) throw new Error(`Unknown product navigation slug: ${slug}`);
    return entry;
  });
}

export const productMenuGroups: readonly NavigationGroup[] = [
  { title: "APPLICATION SERVICES", items: entriesFor(["dns", "cdn", "cache", "load-balancing", "network", "email-routing"]) },
  { title: "SECURITY", items: entriesFor(["ddos-protection", "waf", "firewall", "application-security", "bot-protection", "rate-limiting", "api-security", "email-security"]) },
  { title: "DEVELOPER PLATFORM", items: entriesFor(["workers", "edge-computing", "pages", "hosting", "browser-rendering"]) },
  { title: "DATA & AI", items: entriesFor(["object-storage", "database", "ai-gateway", "ai-platform", "vector-search"]) },
  { title: "ZERO TRUST", items: entriesFor(["access", "zero-trust", "tunnels", "identity", "device-security"]) },
  { title: "MEDIA", items: entriesFor(["image-optimization", "video-streaming", "waiting-room"]) },
] as const;

export const solutionMenuLinks: readonly NavigationEntry[] = [
  { label: "Startups", href: "/solutions/startups" },
  { label: "Enterprise", href: "/solutions/enterprise" },
  { label: "Ecommerce", href: "/solutions/ecommerce" },
  { label: "SaaS", href: "/solutions/saas" },
  { label: "Developers", href: "/solutions/developers" },
  { label: "Security teams", href: "/solutions/security" },
  { label: "Performance teams", href: "/solutions/performance" },
];

export const resourceMenuLinks: readonly NavigationEntry[] = [
  { label: "Developers", href: "/developers" },
  { label: "Documentation", href: "/docs" },
  { label: "Resources", href: "/resources" },
  { label: "Changelog", href: "/changelog" },
  { label: "Trust center", href: "/trust" },
];

const coreSearchEntries: readonly NavigationEntry[] = [
  { label: "Home", href: "/" },
  { label: "Products", href: "/products" },
  { label: "Solutions", href: "/solutions" },
  { label: "Pricing", href: "/pricing" },
  { label: "Network blueprint", href: "/network" },
  { label: "Developers", href: "/developers" },
  { label: "Documentation", href: "/docs" },
  { label: "Resources", href: "/resources" },
  { label: "Blog", href: "/blog" },
  { label: "About", href: "/about" },
  { label: "Contact", href: "/contact" },
  { label: "Sales inquiry", href: "/sales" },
  { label: "Trust center", href: "/trust" },
  { label: "Security", href: "/security" },
  { label: "Development status", href: "/status" },
  { label: "Log in", href: "/login" },
  { label: "Create an account", href: "/signup" },
  { label: "Privacy information", href: "/privacy" },
  { label: "Terms", href: "/terms" },
  { label: "Changelog", href: "/changelog" },
];

const solutionSearchEntries: readonly NavigationEntry[] = [
  { label: "Start with a safer foundation", href: "/solutions/startups" },
  { label: "Plan for enterprise controls", href: "/solutions/enterprise" },
  { label: "Design a resilient commerce stack", href: "/solutions/ecommerce" },
  { label: "Build with clear infrastructure boundaries", href: "/solutions/developers" },
  { label: "Prepare a safer SaaS platform", href: "/solutions/saas" },
  { label: "Make security controls accountable", href: "/solutions/security" },
  { label: "Improve performance with evidence", href: "/solutions/performance" },
];

const developerSearchEntries: readonly NavigationEntry[] = [
  { label: "API overview", href: "/developers/api" },
  { label: "Getting started", href: "/developers/getting-started" },
  { label: "Developer tools", href: "/developers/tools" },
  { label: "SDKs and CLI", href: "/developers/sdks" },
  { label: "Integrations", href: "/developers/integrations" },
];

export const searchEntries: readonly NavigationEntry[] = [
  ...coreSearchEntries,
  ...productTitles.map(([slug, label]) => ({ label, href: `/products/${slug}` })),
  ...solutionSearchEntries,
  ...developerSearchEntries,
];
