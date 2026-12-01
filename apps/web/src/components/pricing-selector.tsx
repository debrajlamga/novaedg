"use client";

import { useState } from "react";

const tiers = [
  { name: "Free", audience: "For learning and early exploration", points: ["Core platform access", "A small starting allowance", "Community documentation"] },
  { name: "Pro", audience: "For individual builders", points: ["Expanded product limits", "Additional policy controls", "Self-serve account tools"] },
  { name: "Business", audience: "For growing teams", points: ["Team collaboration concepts", "Advanced operational controls", "Priority support concept"] },
  { name: "Enterprise", audience: "For complex environments", points: ["Custom deployment requirements", "Identity and audit requirements", "Commercial terms to be discussed"] },
] as const;

export function PricingSelector() {
  const [period, setPeriod] = useState<"monthly" | "yearly">("monthly");

  return (
    <>
      <div aria-label="Planned billing period" className="billing-switch" role="group">
        <button aria-pressed={period === "monthly"} onClick={() => setPeriod("monthly")} type="button">Monthly</button>
        <button aria-pressed={period === "yearly"} onClick={() => setPeriod("yearly")} type="button">Yearly</button>
      </div>
      <p aria-live="polite" className="pricing-period-note">
        {period === "monthly" ? "Monthly plans are not yet priced." : "Annual plans are not yet priced."}
        {" "}All tiers below are concepts, not purchasable offers.
      </p>
      <div className="pricing-grid">
        {tiers.map((tier, index) => (
          <article className={`pricing-card${index === 2 ? " pricing-card--featured" : ""}`} key={tier.name}>
            <div className="pricing-card__heading">
              <span className="badge badge--planned">Planned tier</span>
              <h2>{tier.name}</h2>
              <p>{tier.audience}</p>
            </div>
            <p className="pricing-card__price">Coming soon<span>Pricing not finalized</span></p>
            <ul>{tier.points.map((point) => <li key={point}><span aria-hidden="true">↗</span>{point}</li>)}</ul>
            <a className="button button--outline" href="/sales">{index === 3 ? "Discuss requirements" : "See planned features"} <span aria-hidden="true">→</span></a>
          </article>
        ))}
      </div>
    </>
  );
}
