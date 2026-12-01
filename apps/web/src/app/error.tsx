"use client";

import { useEffect } from "react";
import { ErrorState } from "@/components/ui-primitives";

export default function ErrorPage({
  error,
  reset,
}: {
  readonly error: Error & { readonly digest?: string };
  readonly reset: () => void;
}) {
  useEffect(() => {
    console.error("NOVAEDGE public page failed to render", error.digest);
  }, [error]);

  return (
    <section className="section section--white">
      <div className="content-container error-page">
        <ErrorState
          description="The page could not be displayed. No form or product action was completed; you can safely retry."
          retry={reset}
          title="Something went wrong."
        />
      </div>
    </section>
  );
}
