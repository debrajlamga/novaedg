"use client";

import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";
import { useState, type FormEvent } from "react";

export function DashboardSettings() {
  const { user, loading } = useDashboard();
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [resetPassword, setResetPassword] = useState("");
  const [verifyToken, setVerifyToken] = useState("");
  const [changeToken, setChangeToken] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [changePassword, setChangePassword] = useState("");

  async function requestOtp() {
    if (!user) return;
    setBusy("otp-request");
    setError("");
    setStatus("");
    try {
      await apiRequest("/auth/otp/request", apiJson("POST", { email: user.email }));
      setStatus("OTP requested. Use the code from persisted email delivery.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request OTP.");
    } finally {
      setBusy("");
    }
  }

  async function verifyOtp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!user) return;
    setBusy("otp-verify");
    setError("");
    try {
      await apiRequest("/auth/otp/verify", apiJson("POST", { email: user.email, code: otpCode }));
      setStatus("Email OTP verified and a session was created.");
      window.location.reload();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not verify OTP.");
    } finally {
      setBusy("");
    }
  }

  async function requestReset() {
    if (!user) return;
    setBusy("reset-request");
    setError("");
    setStatus("");
    try {
      await apiRequest("/auth/password-reset/request", apiJson("POST", { email: user.email }));
      setStatus("Password reset requested. The persisted email workflow is unchanged for unknown accounts.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request password reset.");
    } finally {
      setBusy("");
    }
  }

  async function confirmReset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy("reset-confirm");
    setError("");
    setStatus("");
    try {
      await apiRequest(
        "/auth/password-reset/confirm",
        apiJson("POST", { token: resetToken, newPassword: resetPassword }),
      );
      setStatus("Password reset confirmed. The session remains subject to normal security controls.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not confirm password reset.");
    } finally {
      setBusy("");
    }
  }

  async function verifyEmail(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy("email-verify");
    setError("");
    setStatus("");
    try {
      await apiRequest("/auth/verify-email", apiJson("POST", { token: verifyToken }));
      setStatus("Email verification confirmed.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not verify email.");
    } finally {
      setBusy("");
    }
  }

  async function requestEmailChange(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy("email-change-request");
    setError("");
    setStatus("");
    try {
      await apiRequest(
        "/auth/email-change/request",
        apiJson("POST", { newEmail, password: changePassword }),
      );
      setStatus("Email-change verification requested.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request email change.");
    } finally {
      setBusy("");
    }
  }

  async function confirmEmailChange(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy("email-change-confirm");
    setError("");
    setStatus("");
    try {
      await apiRequest("/auth/email-change/confirm", apiJson("POST", { token: changeToken }));
      setStatus("Email change confirmed. Reloading will establish the updated session identity.");
      window.setTimeout(() => window.location.reload(), 500);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not confirm email change.");
    } finally {
      setBusy("");
    }
  }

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
        {error && <p className="form-alert" role="alert">{error}</p>}
        {status && <p className="form-success" role="status">{status}</p>}

        <div className="dashboard-empty">
          <h3>Email verification</h3>
          <p>Confirm a single-use verification token persisted in the email workflow.</p>
          <form className="form-grid" onSubmit={(event) => void verifyEmail(event)}>
            <label>
              Verification token
              <input value={verifyToken} onChange={(event) => setVerifyToken(event.target.value)} required minLength={20} />
            </label>
            <button className="button button--primary" type="submit" disabled={busy === "email-verify"}>
              {busy === "email-verify" ? "Verifying…" : "Verify email"}
            </button>
          </form>
        </div>

        <div className="dashboard-empty">
          <h3>Email-only sign-in code</h3>
          <button className="button button--outline" type="button" disabled={busy === "otp-request"} onClick={() => void requestOtp()}>
            {busy === "otp-request" ? "Requesting…" : "Request OTP"}
          </button>
          <form className="form-grid" onSubmit={(event) => void verifyOtp(event)}>
            <label>
              Six-digit code
              <input value={otpCode} onChange={(event) => setOtpCode(event.target.value)} inputMode="numeric" pattern="[0-9]{6}" minLength={6} maxLength={6} required />
            </label>
            <button className="button button--primary" type="submit" disabled={busy === "otp-verify"}>
              {busy === "otp-verify" ? "Verifying…" : "Verify OTP"}
            </button>
          </form>
        </div>

        <div className="dashboard-empty">
          <h3>Password reset</h3>
          <button className="button button--outline" type="button" disabled={busy === "reset-request"} onClick={() => void requestReset()}>
            {busy === "reset-request" ? "Requesting…" : "Request reset"}
          </button>
          <form className="form-grid" onSubmit={(event) => void confirmReset(event)}>
            <label>
              Reset token
              <input value={resetToken} onChange={(event) => setResetToken(event.target.value)} required minLength={20} />
            </label>
            <label>
              New password
              <input type="password" value={resetPassword} onChange={(event) => setResetPassword(event.target.value)} required minLength={12} maxLength={128} autoComplete="new-password" />
            </label>
            <button className="button button--primary" type="submit" disabled={busy === "reset-confirm"}>
              {busy === "reset-confirm" ? "Resetting…" : "Confirm reset"}
            </button>
          </form>
        </div>

        <div className="dashboard-empty">
          <h3>Email change</h3>
          <form className="form-grid" onSubmit={(event) => void requestEmailChange(event)}>
            <label>
              New email address
              <input type="email" value={newEmail} onChange={(event) => setNewEmail(event.target.value)} required maxLength={320} autoComplete="email" />
            </label>
            <label>
              Current password
              <input type="password" value={changePassword} onChange={(event) => setChangePassword(event.target.value)} required maxLength={128} autoComplete="current-password" />
            </label>
            <button className="button button--primary" type="submit" disabled={busy === "email-change-request"}>
              {busy === "email-change-request" ? "Requesting…" : "Request email change"}
            </button>
          </form>
          <form className="form-grid" onSubmit={(event) => void confirmEmailChange(event)}>
            <label>
              Email-change token
              <input value={changeToken} onChange={(event) => setChangeToken(event.target.value)} required minLength={20} />
            </label>
            <button className="button button--primary" type="submit" disabled={busy === "email-change-confirm"}>
              {busy === "email-change-confirm" ? "Confirming…" : "Confirm email change"}
            </button>
          </form>
        </div>
      </section>
    </div>
  );
}
