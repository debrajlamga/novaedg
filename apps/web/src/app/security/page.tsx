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
      description="NOVAEDGE security controls exist locally in development. No public service currently inspects customer traffic, blocks attacks, or manages production credentials."
      sectionTitle="Local controls are not a live security service."
      sectionDescription="The local API implements authentication, MFA, tenant isolation, audit logs, WAF, firewall and rate limiting for development testing. None of this protects public customer traffic today."
      cards={[
        { title: "Implemented locally", description: "Authentication with MFA, tenant isolation, audit logs, WAF, firewall and rate limiting implemented and tested locally; no public enforcement.", label: "Local only" },
        { title: "Not yet implemented", description: "Public traffic enforcement, provider secret vault operations, independent penetration testing and production key custody.", label: "Unavailable" },
        { title: "Infrastructure requirements", description: "DDoS mitigation, CDN delivery and TLS automation require real network/provider integration and capacity testing.", label: "Not configured" },
      ]}
      steps={["Define threat models and data boundaries.", "Implement server-side identity and authorization.", "Test each service at its real enforcement layer before publishing a protection claim."]}
      notice={{ title: "No active customer protection", body: "NOVAEDGE does not currently filter, proxy, secure or absorb traffic for customer applications." }}
      ctaTitle="Review current project boundaries."
      ctaDescription="The trust center separates implemented foundations from future assurance evidence."
    />
  );
}
