"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import { searchEntries } from "@/content/navigation";

interface SiteSearchProps {
  readonly open: boolean;
  readonly onClose: () => void;
}

export function SiteSearch({ open, onClose }: SiteSearchProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.showModal();
      inputRef.current?.focus();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  const results = useMemo(() => {
    const searchTerm = query.trim().toLocaleLowerCase();
    if (!searchTerm) return [];
    return searchEntries
      .filter(({ href, label }) => `${label} ${href}`.toLocaleLowerCase().includes(searchTerm))
      .slice(0, 8);
  }, [query]);

  return (
    <dialog
      aria-labelledby="site-search-title"
      className="search-dialog"
      onClose={onClose}
      ref={dialogRef}
    >
      <div className="search-dialog__top">
        <h2 className="sr-only" id="site-search-title">Search NOVAEDGE</h2>
        <label className="search-field">
          <span aria-hidden="true" className="search-field__icon">⌕</span>
          <span className="sr-only">Search pages and products</span>
          <input
            autoComplete="off"
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search pages and products"
            ref={inputRef}
            type="search"
            value={query}
          />
          <kbd>ESC</kbd>
        </label>
        <button className="icon-button" onClick={onClose} type="button" aria-label="Close search">
          ×
        </button>
      </div>
      <div aria-live="polite" className="search-results">
        {!query.trim() && <p className="search-hint">Search products, solutions and developer resources.</p>}
        {query.trim() && results.length === 0 && (
          <p className="search-hint">No matching pages. Try a product or solution name.</p>
        )}
        {results.map(({ href, label }) => (
          <Link className="search-result" href={href} key={href} onClick={onClose}>
            <span>{label}</span>
            <span aria-hidden="true">↗</span>
          </Link>
        ))}
      </div>
      <p className="search-dialog__foot">NOVAEDGE public-site search · Product availability is shown on each page.</p>
    </dialog>
  );
}
