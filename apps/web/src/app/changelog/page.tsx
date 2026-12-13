import { PageIntro } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/changelog", {
  title: "Changelog",
  description: "Milestone-level NOVAEDGE project changes. Entries describe implementation progress, not production releases.",
});

const entries = [
  { date: "27 NOV 2026", milestone: "M1 · IN PROGRESS", title: "Public website foundation", body: "Added the initial Next.js public-site workspace, original brand direction, shared navigation components and product/solution route content. Quality checks and browser review are in progress. No customer cloud products are live." },
  { date: "27 NOV 2026", milestone: "M0 · FOUNDATION", title: "Application foundation", body: "Added the npm workspace, strict TypeScript API, process health endpoints, configuration validation, tests and CI configuration. Remote CI evidence remains outstanding." },
  { date: "13 DEC 2026", milestone: "NATIVE DEPLOYMENT", title: "Container tooling removed", body: "Deployment is now fully native: systemd services, system PostgreSQL and ClamAV, and a native Caddy binary. No container runtime is used anywhere in the project." },
] as const;

export default function ChangelogPage() {
  return (
    <section className="section section--white">
      <div className="content-container">
        <PageIntro eyebrow="PROJECT CHANGELOG" title="Progress, without pretending it's a release." description="These entries track the development project. They are not production release notes and do not represent live customer services." />
        <div className="timeline">
          {entries.map((entry) => (
            <article className="timeline-entry" key={entry.title}>
              <div className="timeline-entry__meta"><span>{entry.date}</span><span>{entry.milestone}</span></div>
              <div className="timeline-entry__body"><h2>{entry.title}</h2><p>{entry.body}</p></div>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
