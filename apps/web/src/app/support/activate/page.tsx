"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import { apiJson, apiRequest } from "@/lib/api";

export default function SupportInvitationActivationPage() {
  const [token, setToken] = useState("");
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setToken(new URLSearchParams(window.location.search).get("token") ?? "");
  }, []);

  async function activate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setStatus("");
    if (!token) {
      setError("This invitation link is missing its activation token.");
      return;
    }
    if (password !== confirmation) {
      setError("The password entries do not match.");
      return;
    }
    setBusy(true);
    try {
      await apiRequest("/support/staff/invitations/accept", apiJson("POST", { token, password }));
      setToken("");
      setPassword("");
      setConfirmation("");
      setStatus("Your internal support account is active. Sign in to continue.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The invitation could not be activated.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="section section--white account-page">
      <div className="account-card">
        <p className="eyebrow">NOVAEDGE INTERNAL SUPPORT</p>
        <h1>Activate your support account.</h1>
        <p>Set a password for the single-use invitation sent to your email address.</p>
        {error && <p className="form-alert" role="alert">{error}</p>}
        {status
          ? <p role="status">{status} <Link href="/login">Sign in</Link></p>
          : <form className="account-form" onSubmit={(event) => void activate(event)} aria-busy={busy}>
              <label htmlFor="support-password">New password</label>
              <input id="support-password" autoComplete="new-password" type="password" minLength={12} maxLength={128} required value={password} onChange={(event) => setPassword(event.target.value)} />
              <label htmlFor="support-password-confirmation">Confirm password</label>
              <input id="support-password-confirmation" autoComplete="new-password" type="password" minLength={12} maxLength={128} required value={confirmation} onChange={(event) => setConfirmation(event.target.value)} />
              <button className="button button--primary" disabled={busy || !token}>{busy ? "Activating…" : "Activate support account"}</button>
            </form>}
      </div>
    </section>
  );
}
