import Link from "next/link";

export default function SolutionNotFound() {
  return (
    <section className="section section--white">
      <div className="content-container empty-state">
        <p className="eyebrow">SOLUTION NOT FOUND</p>
        <h1>That blueprint isn&apos;t here.</h1>
        <p>Browse the available audience-specific solution pages.</p>
        <Link className="button button--primary" href="/solutions">Explore solutions</Link>
      </div>
    </section>
  );
}
