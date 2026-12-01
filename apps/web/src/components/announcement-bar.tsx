"use client";

import Link from "next/link";
import { useState } from "react";

export function AnnouncementBar() {
  const [visible, setVisible] = useState(true);

  if (!visible) return null;

  return (
    <div className="announcement">
      <p>
        <span className="announcement__label">IN DEVELOPMENT</span>
        <span>Explore the NOVAEDGE platform blueprint.</span>
        <Link href="/products">See what&apos;s planned <span aria-hidden="true">→</span></Link>
      </p>
      <button
        aria-label="Dismiss announcement"
        className="icon-button announcement__close"
        onClick={() => setVisible(false)}
        type="button"
      >
        <span aria-hidden="true">×</span>
      </button>
    </div>
  );
}
