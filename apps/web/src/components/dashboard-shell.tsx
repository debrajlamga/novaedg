"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { DashboardProvider, useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

function DashboardFrame({ children }: { readonly children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const {
    user,
    organizations,
    selectedOrganizationId,
    projects,
    selectedProjectId,
    loading,
    error,
    selectOrganization,
    selectProject,
  } = useDashboard();
  const [logoutError, setLogoutError] = useState("");
  const [supportStaff, setSupportStaff] = useState(false);
  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );

  useEffect(() => {
    let active = true;
    if (!loading && user) {
      void apiRequest("/support/internal/agents")
        .then(() => { if (active) setSupportStaff(true); })
        .catch(() => { if (active) setSupportStaff(false); });
    } else {
      setSupportStaff(false);
    }
    return () => { active = false; };
  }, [loading, user]);

  async function logout() {
    setLogoutError("");
    try {
      await apiRequest<void>("/auth/logout", apiJson("POST"));
      router.replace("/login");
    } catch (reason) {
      setLogoutError(
        reason instanceof Error ? reason.message : "Could not log out.",
      );
    }
  }

  if (loading) {
    return (
      <div className="dashboard-loading" role="status">
        Loading your NOVAEDGE workspace…
      </div>
    );
  }

  return (
    <div className="dashboard-shell">
      <header className="dashboard-header">
        <Link className="dashboard-brand" href="/dashboard" aria-label="NOVAEDGE dashboard">
          <span className="dashboard-brand__symbol" aria-hidden="true">N</span>
          <span>NOVA<span>EDGE</span></span>
        </Link>
        <div className="dashboard-selectors">
          <label>
            <span>Organization</span>
            <select
              aria-label="Select organization"
              value={selectedOrganizationId}
              onChange={(event) => selectOrganization(event.target.value)}
            >
              <option value="">No organization selected</option>
              {organizations.map((organization) => (
                <option key={organization.id} value={organization.id}>
                  {organization.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>Project</span>
            <select
              aria-label="Select project"
              value={selectedProjectId}
              disabled={!selectedOrganizationId || projects.length === 0}
              onChange={(event) => selectProject(event.target.value)}
            >
              <option value="">
                {projects.length === 0 ? "No projects yet" : "Select project"}
              </option>
              {projects.map((project) => (
                <option key={project.id} value={project.id}>
                  {project.name}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="dashboard-account">
          <span title={user?.email}>{user?.email}</span>
          <button className="button button--small button--outline" type="button" onClick={logout}>
            Log out
          </button>
        </div>
      </header>
      <div className="dashboard-body">
        <nav className="dashboard-nav" aria-label="Workspace navigation">
          <Link href="/dashboard" aria-current={pathname === "/dashboard" ? "page" : undefined}>Overview</Link>
          <Link href="/dashboard#organization-settings">Organization settings</Link>
          <Link href="/dashboard/organization" aria-current={pathname === "/dashboard/organization" ? "page" : undefined}>Members &amp; access</Link>
          <Link href="/dashboard#project-management">Projects</Link>
          <Link href="/dashboard/domains" aria-current={pathname.startsWith("/dashboard/domains") ? "page" : undefined}>Domains</Link>
          <Link href="/dashboard/infrastructure" aria-current={pathname.startsWith("/dashboard/infrastructure") ? "page" : undefined}>Infrastructure</Link>
          <Link href="/dashboard/dns" aria-current={pathname.startsWith("/dashboard/dns") ? "page" : undefined}>DNS</Link>
          <Link href="/dashboard/proxy" aria-current={pathname.startsWith("/dashboard/proxy") ? "page" : undefined}>Proxy</Link>
          <Link href="/dashboard/tls" aria-current={pathname.startsWith("/dashboard/tls") ? "page" : undefined}>TLS / SSL</Link>
          <Link href="/dashboard/waf" aria-current={pathname.startsWith("/dashboard/waf") ? "page" : undefined}>WAF</Link>
          <Link href="/dashboard/rate-limits" aria-current={pathname.startsWith("/dashboard/rate-limits") ? "page" : undefined}>Rate limiting</Link>
          <Link href="/dashboard/ddos" aria-current={pathname.startsWith("/dashboard/ddos") ? "page" : undefined}>DDoS protection</Link>
          <Link href="/dashboard/bot-management" aria-current={pathname.startsWith("/dashboard/bot-management") ? "page" : undefined}>Bot management</Link>
          <Link href="/dashboard/firewall" aria-current={pathname.startsWith("/dashboard/firewall") ? "page" : undefined}>Advanced firewall</Link>
          <Link href="/dashboard/api-security" aria-current={pathname.startsWith("/dashboard/api-security") ? "page" : undefined}>API security</Link>
          <Link href="/dashboard/analytics" aria-current={pathname.startsWith("/dashboard/analytics") ? "page" : undefined}>Analytics</Link>
          <Link href="/dashboard/jobs" aria-current={pathname.startsWith("/dashboard/jobs") ? "page" : undefined}>Background jobs</Link>
          <Link href="/dashboard/email" aria-current={pathname.startsWith("/dashboard/email") ? "page" : undefined}>Email</Link>
          <Link href="/dashboard/support" aria-current={pathname.startsWith("/dashboard/support") && !pathname.startsWith("/dashboard/internal-support") ? "page" : undefined}>Support</Link>
          <Link href="/dashboard/alerts" aria-current={pathname.startsWith("/dashboard/alerts") ? "page" : undefined}>Alerts</Link>
          {supportStaff && <Link href="/dashboard/platform-alerts" aria-current={pathname.startsWith("/dashboard/platform-alerts") ? "page" : undefined}>Platform alerts</Link>}
          {supportStaff && <Link href="/dashboard/host-metrics" aria-current={pathname.startsWith("/dashboard/host-metrics") ? "page" : undefined}>Host resources</Link>}
          {supportStaff && <Link href="/dashboard/storage-health" aria-current={pathname.startsWith("/dashboard/storage-health") ? "page" : undefined}>Storage health</Link>}
          {supportStaff && <Link href="/dashboard/storage-replication" aria-current={pathname.startsWith("/dashboard/storage-replication") ? "page" : undefined}>Storage replication</Link>}
          {supportStaff && <Link href="/dashboard/internal-support" aria-current={pathname.startsWith("/dashboard/internal-support") ? "page" : undefined}>Staff support</Link>}
          <Link href="/dashboard/storage" aria-current={pathname.startsWith("/dashboard/storage") ? "page" : undefined}>Object storage</Link>
          <Link href="/dashboard/api-keys" aria-current={pathname === "/dashboard/api-keys" ? "page" : undefined}>API keys</Link>
          <Link href="/dashboard/settings" aria-current={pathname === "/dashboard/settings" ? "page" : undefined}>Account settings</Link>
          <Link href="/" className="dashboard-nav__public">Public website</Link>
        </nav>
        <div className="dashboard-main">
          {selectedOrganization && (
            <p className="dashboard-context">
              {selectedOrganization.name} <span>·</span> {selectedOrganization.role}
            </p>
          )}
          {error && <p className="form-alert" role="alert">{error}</p>}
          {logoutError && <p className="form-alert" role="alert">{logoutError}</p>}
          {children}
        </div>
      </div>
    </div>
  );
}

export function DashboardShell({ children }: { readonly children: ReactNode }) {
  return (
    <DashboardProvider>
      <DashboardFrame>{children}</DashboardFrame>
    </DashboardProvider>
  );
}
