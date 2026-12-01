import { InfoPage } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/trust", {
  title: "Trust center",
  description: "NOVAEDGE trust information and explicit notes about unavailable security, compliance and operational evidence.",
});

export default function TrustPage() {
  return (
    <InfoPage
      eyebrow="TRUST CENTER"
      title="Trust starts with saying what is not ready."
      description="NOVAEDGE is an early project. This page explains current boundaries; it is not a trust attestation, audit report or service commitment."
      sectionTitle="What we can state today."
      sectionDescription="The public marketing application and local API foundation exist. A production customer platform, provider integrations and operational assurance program do not."
      cards={[
        { title: "No certifications claimed", description: "NOVAEDGE does not claim SOC 2, ISO 27001, PCI DSS, GDPR certification or another compliance attestation." },
        { title: "No customer data plane", description: "There are no customer accounts, domain records, traffic logs, billing records or provider secrets managed by a live product." },
        { title: "No availability promise", description: "There are no production service-level agreements, uptime figures or incident-response commitments." },
      ]}
      steps={["Review the service's actual implementation and data flows.", "Assess legal, privacy and security requirements with qualified professionals.", "Wait for verified provider, audit and operating evidence before relying on a service."]}
      notice={{ title: "Do not send confidential data", body: "The contact form is not delivered or stored by the application, but this development website is not a confidential submission channel." }}
      ctaTitle="Read the current security overview."
      ctaDescription="See the foundation controls and the important safeguards that are not yet implemented."
    />
  );
}
