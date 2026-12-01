import { InfoPage } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/security", {
  title: "Security",
  description: "NOVAEDGE security overview: project-stage controls, unimplemented safeguards and no active customer traffic protection.",
});

export default function SecurityPage() {
  return (
    <InfoPage
      eyebrow="SECURITY OVERVIEW"
      title="Security claims need an enforcement point."
      description="NOVAEDGE is developing its foundation. The website does not inspect customer traffic, block attacks, manage credentials or provide a security product."
      sectionTitle="A foundation is not a security service."
      sectionDescription="The current API validates basic runtime configuration and exposes process health. These measures are not customer account or network security."
      cards={[
        { title: "Implemented foundation", description: "Strict TypeScript tooling, a loopback API default, environment validation and a minimal health-only API.", label: "Foundation only" },
        { title: "Not yet implemented", description: "Authentication, MFA, tenant isolation, customer audit logs, provider secret vault, WAF, firewall and rate limiting.", label: "Unavailable" },
        { title: "Infrastructure requirements", description: "DDoS mitigation, CDN delivery and TLS automation require real network/provider integration and capacity testing.", label: "Not configured" },
      ]}
      steps={["Define threat models and data boundaries.", "Implement server-side identity and authorization.", "Test each service at its real enforcement layer before publishing a protection claim."]}
      notice={{ title: "No active customer protection", body: "NOVAEDGE does not currently filter, proxy, secure or absorb traffic for customer applications." }}
      ctaTitle="Review current project boundaries."
      ctaDescription="The trust center separates implemented foundations from future assurance evidence."
    />
  );
}
