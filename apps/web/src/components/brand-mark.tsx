import Link from "next/link";

interface BrandMarkProps {
  readonly compact?: boolean;
}

export function BrandMark({ compact = false }: BrandMarkProps) {
  return (
    <Link aria-label="NOVAEDGE home" className="brand-mark" href="/">
      <svg
        aria-hidden="true"
        className="brand-mark__symbol"
        fill="none"
        viewBox="0 0 42 42"
      >
        <path d="M7 31.5V10.5L35 31.5V10.5" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="4" />
        <path d="M7 31.5L35 10.5" opacity=".38" stroke="currentColor" strokeLinecap="round" strokeWidth="2" />
        <circle cx="7" cy="10.5" fill="#68e0ce" r="3" />
        <circle cx="35" cy="31.5" fill="#68e0ce" r="3" />
      </svg>
      {!compact && (
        <span className="brand-mark__word">
          NOVA<span>EDGE</span>
        </span>
      )}
    </Link>
  );
}
