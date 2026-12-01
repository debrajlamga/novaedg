import Link from "next/link";
import { BrandMark } from "@/components/brand-mark";

const footerGroups = [
  {
    title: "Platform",
    links: [
      ["Products", "/products"],
      ["Solutions", "/solutions"],
      ["Network blueprint", "/network"],
      ["Planned pricing", "/pricing"],
      ["Service status", "/status"],
    ],
  },
  {
    title: "Developers",
    links: [
      ["Developer hub", "/developers"],
      ["API overview", "/developers/api"],
      ["Documentation", "/docs"],
      ["Resources", "/resources"],
      ["Changelog", "/changelog"],
    ],
  },
  {
    title: "Company",
    links: [
      ["About NOVAEDGE", "/about"],
      ["Contact", "/contact"],
      ["Talk to the team", "/sales"],
      ["Trust center", "/trust"],
      ["Security", "/security"],
    ],
  },
  {
    title: "Legal",
    links: [
      ["Privacy information", "/privacy"],
      ["Terms placeholder", "/terms"],
    ],
  },
] as const;

export function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="site-footer__main">
        <div className="site-footer__brand">
          <BrandMark />
          <p>Infrastructure, made more understandable.</p>
          <p className="site-footer__note">NOVAEDGE is in development. No edge network, DNS, security, compute or storage service is currently available.</p>
        </div>
        <div className="site-footer__groups">
          {footerGroups.map((group) => (
            <nav aria-label={group.title} className="footer-group" key={group.title}>
              <h2>{group.title}</h2>
              {group.links.map(([label, href]) => <Link href={href} key={href}>{label}</Link>)}
            </nav>
          ))}
        </div>
      </div>
      <div className="site-footer__bottom">
        <p>© {new Date().getFullYear()} NOVAEDGE · Independent infrastructure project</p>
        <p><span className="status-dot" aria-hidden="true" /> Development preview · No production service status feed</p>
      </div>
    </footer>
  );
}
