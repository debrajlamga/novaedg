export function AvailabilityBadge({ status = "Planned" }: { readonly status?: string }) {
  return (
    <span className="availability-badge">
      <span aria-hidden="true" className="availability-badge__dot" />
      {status}
    </span>
  );
}
