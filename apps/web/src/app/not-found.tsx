import Link from "next/link";

export default function NotFound() {
  return (
    <section className="section section--white">
      <div className="content-container empty-state">
        <p className="eyebrow">404 · ROUTE NOT FOUND</p>
        <h1>This path is outside the blueprint.</h1>
        <p>Check the address or return to the NOVAEDGE homepage.</p>
        <div className="button-row"><Link className="button button--primary" href="/">Go home</Link><Link className="button button--outline" href="/products">Explore products</Link></div>
      </div>
    </section>
  );
}
