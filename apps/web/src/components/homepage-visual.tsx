export function HomepageVisual() {
  return (
    <div aria-label="Illustrative service architecture; NOVAEDGE network services are not yet operating" className="hero-visual" role="img">
      <div className="hero-visual__grid" />
      <div className="hero-visual__orbit hero-visual__orbit--one" />
      <div className="hero-visual__orbit hero-visual__orbit--two" />
      <div className="hero-visual__core">
        <svg aria-hidden="true" fill="none" viewBox="0 0 42 42">
          <path d="M7 31.5V10.5L35 31.5V10.5" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="3" />
          <circle cx="7" cy="10.5" fill="#68e0ce" r="3" />
          <circle cx="35" cy="31.5" fill="#68e0ce" r="3" />
        </svg>
        <span>NOVAEDGE<br />CONTROL PLANE</span>
      </div>
      <div className="visual-node visual-node--dns"><span>01</span><strong>DNS</strong><small>Planned</small></div>
      <div className="visual-node visual-node--security"><span>02</span><strong>Security</strong><small>Planned</small></div>
      <div className="visual-node visual-node--compute"><span>03</span><strong>Compute</strong><small>Planned</small></div>
      <div className="visual-node visual-node--data"><span>04</span><strong>Data &amp; AI</strong><small>Planned</small></div>
      <div className="hero-visual__caption"><span aria-hidden="true" /> Illustrative platform architecture · Not a live network</div>
    </div>
  );
}

export function EcosystemDiagram() {
  return (
    <div aria-label="Conceptual NOVAEDGE service relationships, not an operating network" className="ecosystem-diagram" role="img">
      <div className="ecosystem-diagram__line ecosystem-diagram__line--a" />
      <div className="ecosystem-diagram__line ecosystem-diagram__line--b" />
      <div className="ecosystem-diagram__line ecosystem-diagram__line--c" />
      <div className="ecosystem-diagram__core"><span aria-hidden="true">N</span><strong>NOVAEDGE</strong><small>Control plane concept</small></div>
      <div className="ecosystem-node ecosystem-node--traffic"><span>01</span><strong>Traffic</strong></div>
      <div className="ecosystem-node ecosystem-node--security"><span>02</span><strong>Security</strong></div>
      <div className="ecosystem-node ecosystem-node--compute"><span>03</span><strong>Compute</strong></div>
      <div className="ecosystem-node ecosystem-node--data"><span>04</span><strong>Data</strong></div>
      <div className="ecosystem-diagram__foot">Conceptual relationships · Services are not currently available</div>
    </div>
  );
}
