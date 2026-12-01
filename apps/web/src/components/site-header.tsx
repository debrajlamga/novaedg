"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { BrandMark } from "@/components/brand-mark";
import { AnnouncementBar } from "@/components/announcement-bar";
import { SiteSearch } from "@/components/site-search";
import { productMenuGroups, resourceMenuLinks, solutionMenuLinks } from "@/content/navigation";

export function SiteHeader() {
  const [menu, setMenu] = useState<"products" | "solutions" | "resources" | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);

  useEffect(() => {
    function closeOnEscape(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setMenu(null);
        setMobileOpen(false);
      }
    }
    function openSearchShortcut(event: KeyboardEvent) {
      const target = event.target;
      const isTextEntry = target instanceof HTMLElement &&
        (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName));
      if (event.key === "/" && !event.metaKey && !event.ctrlKey && !event.altKey && !isTextEntry) {
        event.preventDefault();
        setSearchOpen(true);
      }
    }
    window.addEventListener("keydown", closeOnEscape);
    window.addEventListener("keydown", openSearchShortcut);
    return () => {
      window.removeEventListener("keydown", closeOnEscape);
      window.removeEventListener("keydown", openSearchShortcut);
    };
  }, []);

  function toggleMenu(next: "products" | "solutions" | "resources") {
    setMenu((current) => current === next ? null : next);
  }

  function closeNavigation() {
    setMenu(null);
    setMobileOpen(false);
  }

  return (
    <>
      <AnnouncementBar />
      <header className="site-header" onKeyDown={(event) => {
        if (event.key === "Escape") closeNavigation();
      }}>
        <div className="site-header__inner">
          <BrandMark />
          <button
            aria-expanded={mobileOpen}
            aria-label={mobileOpen ? "Close navigation" : "Open navigation"}
            className="mobile-menu-toggle"
            onClick={() => setMobileOpen((open) => !open)}
            type="button"
          >
            <span aria-hidden="true">{mobileOpen ? "×" : "☰"}</span>
          </button>
          <nav aria-label="Main navigation" className={`main-nav${mobileOpen ? " main-nav--open" : ""}`}>
            <div className="nav-disclosure">
              <button
                aria-controls="products-menu"
                aria-expanded={menu === "products"}
                className={`nav-link nav-link--trigger${menu === "products" ? " is-open" : ""}`}
                onClick={() => toggleMenu("products")}
                type="button"
              >
                Products <span aria-hidden="true">⌄</span>
              </button>
              {menu === "products" && (
                <div className="mega-menu" id="products-menu">
                  <div className="mega-menu__heading">
                    <p className="eyebrow">THE PLATFORM</p>
                    <p>One blueprint. Clear boundaries between what&apos;s planned and what&apos;s live.</p>
                    <Link href="/products" onClick={closeNavigation}>Explore all products <span aria-hidden="true">→</span></Link>
                  </div>
                  <div className="mega-menu__groups">
                    {productMenuGroups.map((group) => (
                      <section aria-label={group.title} className="mega-menu__group" key={group.title}>
                        <h2>{group.title}</h2>
                        {group.items.map((item) => {
                          return (
                            <Link href={item.href} key={item.href} onClick={closeNavigation}>
                              {item.label}
                              <span aria-hidden="true">↗</span>
                            </Link>
                          );
                        })}
                      </section>
                    ))}
                  </div>
                </div>
              )}
            </div>
            <div className="nav-disclosure">
              <button
                aria-controls="solutions-menu"
                aria-expanded={menu === "solutions"}
                className={`nav-link nav-link--trigger${menu === "solutions" ? " is-open" : ""}`}
                onClick={() => toggleMenu("solutions")}
                type="button"
              >
                Solutions <span aria-hidden="true">⌄</span>
              </button>
              {menu === "solutions" && (
                <div className="simple-menu" id="solutions-menu">
                  {solutionMenuLinks.map(({ label, href }) => (
                    <Link href={href} key={href} onClick={closeNavigation}>{label}<span aria-hidden="true">↗</span></Link>
                  ))}
                  <Link className="simple-menu__all" href="/solutions" onClick={closeNavigation}>All solutions →</Link>
                </div>
              )}
            </div>
            <Link className="nav-link" href="/pricing" onClick={closeNavigation}>Pricing</Link>
            <div className="nav-disclosure">
              <button
                aria-controls="resources-menu"
                aria-expanded={menu === "resources"}
                className={`nav-link nav-link--trigger${menu === "resources" ? " is-open" : ""}`}
                onClick={() => toggleMenu("resources")}
                type="button"
              >
                Developers <span aria-hidden="true">⌄</span>
              </button>
              {menu === "resources" && (
                <div className="simple-menu" id="resources-menu">
                  {resourceMenuLinks.map(({ label, href }) => (
                    <Link href={href} key={href} onClick={closeNavigation}>{label}<span aria-hidden="true">↗</span></Link>
                  ))}
                </div>
              )}
            </div>
            <Link className="nav-link nav-link--mobile" href="/about" onClick={closeNavigation}>Company</Link>
            <div className="nav-mobile-actions">
              <button className="button button--quiet" onClick={() => { setSearchOpen(true); closeNavigation(); }} type="button">Search</button>
              <Link className="button button--quiet" href="/login" onClick={closeNavigation}>Log in</Link>
              <Link className="button button--primary" href="/signup" onClick={closeNavigation}>Get started <span aria-hidden="true">→</span></Link>
            </div>
          </nav>
          <div className="site-header__actions">
            <button
              aria-label="Search public pages"
              className="search-trigger"
              onClick={() => setSearchOpen(true)}
              type="button"
            >
              <span aria-hidden="true">⌕</span><span>Search</span><kbd>/</kbd>
            </button>
            <Link className="nav-link site-header__login" href="/login">Log in</Link>
            <Link className="button button--primary button--small" href="/signup">Get started <span aria-hidden="true">→</span></Link>
          </div>
        </div>
      </header>
      <SiteSearch open={searchOpen} onClose={() => setSearchOpen(false)} />
    </>
  );
}
