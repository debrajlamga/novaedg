import { LoadingSkeleton } from "@/components/ui-primitives";

export default function Loading() {
  return (
    <section aria-busy="true" aria-label="Loading NOVAEDGE page" className="section section--white">
      <div className="content-container loading-page">
        <LoadingSkeleton label="Loading page content" />
      </div>
    </section>
  );
}
