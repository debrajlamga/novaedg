import type { ReactNode } from "react";

export function LoadingSkeleton({ label = "Loading content" }: { readonly label?: string }) {
  return (
    <div aria-label={label} aria-live="polite" className="loading-skeleton" role="status">
      <span className="loading-skeleton__line loading-skeleton__line--short" />
      <span className="loading-skeleton__line" />
      <span className="loading-skeleton__line loading-skeleton__line--medium" />
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  readonly title: string;
  readonly description: string;
  readonly action?: { readonly label: string; readonly href: string };
}) {
  return (
    <section className="empty-state" aria-labelledby="empty-state-title">
      <span aria-hidden="true" className="empty-state__symbol">N</span>
      <h2 id="empty-state-title">{title}</h2>
      <p>{description}</p>
      {action && <a className="button button--outline" href={action.href}>{action.label}</a>}
    </section>
  );
}

export function ErrorState({
  title,
  description,
  retry,
}: {
  readonly title: string;
  readonly description: string;
  readonly retry?: () => void;
}) {
  return (
    <section aria-labelledby="error-state-title" className="error-state" role="alert">
      <span aria-hidden="true">!</span>
      <div><h2 id="error-state-title">{title}</h2><p>{description}</p></div>
      {retry && <button className="button button--outline" onClick={retry} type="button">Try again</button>}
    </section>
  );
}

export function Toast({
  children,
  tone = "info",
}: {
  readonly children: ReactNode;
  readonly tone?: "info" | "error";
}) {
  return <div className={`toast toast--${tone}`} role={tone === "error" ? "alert" : "status"}>{children}</div>;
}

export function Tooltip({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <span className="tooltip">
      {children}
      <span className="tooltip__content" role="tooltip">{label}</span>
    </span>
  );
}

export function Icon({ name, label }: {
  readonly name: "arrow" | "search" | "network" | "shield" | "code";
  readonly label?: string;
}) {
  const paths = {
    arrow: <path d="M5 12h14m-6-6 6 6-6 6" />,
    search: <><circle cx="10.8" cy="10.8" r="6.8" /><path d="m16 16 4 4" /></>,
    network: <><circle cx="12" cy="5" r="2" /><circle cx="5" cy="18" r="2" /><circle cx="19" cy="18" r="2" /><path d="m11 7-5 9m7-9 5 9M7 18h10" /></>,
    shield: <path d="M12 3 19 6v5c0 4.5-2.9 8-7 10-4.1-2-7-5.5-7-10V6l7-3Z" />,
    code: <><path d="m8 8-4 4 4 4m8-8 4 4-4 4m-3-10-2 12" /></>,
  } as const;

  return (
    <svg aria-hidden={label ? undefined : true} aria-label={label} className="ui-icon" fill="none" role={label ? "img" : undefined} stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.7" viewBox="0 0 24 24">
      {paths[name]}
    </svg>
  );
}
