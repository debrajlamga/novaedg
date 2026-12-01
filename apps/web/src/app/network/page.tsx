import { CtaPanel, InfoPage } from "@/components/marketing-sections";
import { EcosystemDiagram } from "@/components/homepage-visual";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/network", {
  title: "Network blueprint",
  description: "Understand the network and edge capabilities NOVAEDGE intends to build—and the infrastructure that does not yet exist.",
});

export default function NetworkPage() {
  return (
    <>
      <InfoPage
        eyebrow="NETWORK BLUEPRINT"
        title="A network is an operating commitment."
        description="NOVAEDGE is designed with a future edge and network services vision. No global footprint, edge locations, Anycast routes or DDoS capacity are currently deployed."
        sectionTitle="What responsible network delivery requires."
        sectionDescription="Software is one part of a network service. Locations, routing, transit, capacity, monitoring and response operations must be built and verified."
        cards={[
          { title: "Locations and capacity", description: "A region must exist, be operated and have capacity evidence before we describe it as available." },
          { title: "Routing and upstreams", description: "Anycast and traffic delivery depend on routing policy, upstream relationships and tested network operations." },
          { title: "Measured performance", description: "Latency, reach and availability require published methods and measurements from real infrastructure." },
        ]}
        steps={["Establish a supported location and service boundary.", "Validate routing, upstream capacity and failover.", "Publish measured coverage and operational limits."]}
        notice={{ title: "No live footprint", body: "There is no network map because there are no NOVAEDGE service locations to map." }}
        ctaTitle="See the product areas being planned."
        ctaDescription="Explore the architecture concepts without mistaking them for an operating network."
      />
      <section className="section section--dark">
        <div className="content-container">
          <div className="section-heading"><div><p className="eyebrow">CONCEPTUAL MODEL</p><h2>Connected services, not claimed locations.</h2><p>This diagram describes product relationships only. It is not a map, a route, or a representation of live infrastructure.</p></div></div>
          <EcosystemDiagram />
        </div>
      </section>
      <section className="content-container section-cta">
        <CtaPanel eyebrow="NETWORK SERVICES" title="No coverage claims without evidence." description="Review the broader platform blueprint and the current service availability notes." href="/products/network" label="Explore network services" />
      </section>
    </>
  );
}
