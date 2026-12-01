"use client";

import { useDashboard } from "@/components/dashboard-context";

export function DashboardSettings() {
  const { user, loading } = useDashboard();

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">ACCOUNT</p>
        <h1>Account settings</h1>
        <p>Your current account profile and security availability.</p>
      </div>
      <section className="dashboard-card">
        <p className="eyebrow">PROFILE</p>
        <h2>Account details</h2>
        {loading ? (
          <p role="status">Loading account details…</p>
        ) : (
          <dl className="dashboard-details">
            <div><dt>Email address</dt><dd>{user?.email ?? "Unavailable"}</dd></div>
            <div><dt>Account ID</dt><dd><code>{user?.id ?? "Unavailable"}</code></dd></div>
          </dl>
        )}
      </section>
      <section className="dashboard-card">
        <p className="eyebrow">SECURITY</p>
        <h2>Security controls</h2>
        <div className="dashboard-empty">
          <h3>Email verification and password recovery are not configured</h3>
          <p>
            Account recovery cannot be completed until an email delivery
            provider is connected. Multi-factor authentication and profile
            changes are planned, not available.
          </p>
        </div>
      </section>
    </div>
  );
}
