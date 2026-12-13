"use client";

import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";
import { useEffect, useState, type FormEvent } from "react";

export function DashboardSettings() {
  const { user, loading } = useDashboard();
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [resetPassword, setResetPassword] = useState("");
  const [resetMfaCode, setResetMfaCode] = useState("");
  const [resetRecoveryCode, setResetRecoveryCode] = useState("");
  const [verifyToken, setVerifyToken] = useState("");
  const [changeToken, setChangeToken] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [changePassword, setChangePassword] = useState("");
  const [mfaStatus, setMfaStatus] = useState<{
    enabled: boolean;
    enrolledAt: string | null;
    enabledAt: string | null;
    recoveryCodesRemaining: number;
  } | null>(null);
  const [sessions, setSessions] = useState<Array<{
    familyId: string;
    current: boolean;
    createdAt: string;
    lastActiveAt: string;
    ipAddress: string | null;
    userAgent: string | null;
    status: string;
  }>>([]);
  const [securityEvents, setSecurityEvents] = useState<Array<{
    id: string;
    action: string;
    resourceType: string;
    resourceId: string | null;
    createdAt: string;
  }>>([]);
  const [mfaPassword, setMfaPassword] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [mfaRecoveryCode, setMfaRecoveryCode] = useState("");
  const [enrollment, setEnrollment] = useState<{ secret: string; provisioningUri: string; qrDataUrl: string } | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  useEffect(() => {
    let active = true;
    if (!user) return () => { active = false; };
    void Promise.all([
      apiRequest<{ mfa: {
        enabled: boolean;
        enrolledAt: string | null;
        enabledAt: string | null;
        recoveryCodesRemaining: number;
      } }>("/auth/security/mfa"),
      apiRequest<{ sessions: typeof sessions }>("/auth/security/sessions"),
      apiRequest<{ events: typeof securityEvents }>("/auth/security/events"),
    ]).then(([mfa, sessionList, eventList]) => {
      if (!active) return;
      setMfaStatus(mfa.mfa);
      setSessions(sessionList.sessions);
      setSecurityEvents(eventList.events);
    }).catch((reason) => {
      if (active) setError(reason instanceof Error ? reason.message : "Could not load account security.");
    });
    return () => { active = false; };
  }, [user]);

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
        apiJson("POST", {
          token: resetToken,
          newPassword: resetPassword,
          ...(resetMfaCode ? { mfaCode: resetMfaCode } : {}),
          ...(resetRecoveryCode ? { recoveryCode: resetRecoveryCode } : {}),
        }),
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

  async function enrollMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy("mfa-enroll");
    setError("");
    setStatus("");
    try {
      const result = await apiRequest<{ enrollment: { secret: string; provisioningUri: string; qrDataUrl: string } }>(
        "/auth/security/mfa/enroll",
        apiJson("POST", { password: mfaPassword }),
      );
      setEnrollment(result.enrollment);
      setStatus("Authenticator enrollment started. Scan the QR code, then enter its six-digit code.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not start MFA enrollment.");
    } finally {
      setBusy("");
    }
  }

  async function confirmMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy("mfa-confirm");
    setError("");
    try {
      const result = await apiRequest<{ mfa: { enabled: boolean }; recoveryCodes: string[] }>(
        "/auth/security/mfa/confirm",
        apiJson("POST", { code: mfaCode }),
      );
      setEnrollment(null);
      setMfaCode("");
      setRecoveryCodes(result.recoveryCodes);
      setMfaStatus((current) => current
        ? { ...current, enabled: result.mfa.enabled, recoveryCodesRemaining: result.recoveryCodes.length }
        : { enabled: result.mfa.enabled, enrolledAt: null, enabledAt: new Date().toISOString(), recoveryCodesRemaining: result.recoveryCodes.length });
      setStatus("MFA enabled. Save the recovery codes shown below.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not confirm MFA.");
    } finally {
      setBusy("");
    }
  }

  async function disableMfa(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!window.confirm("Disable multi-factor authentication? This will revoke all unused recovery codes.")) return;
    setBusy("mfa-disable");
    setError("");
    setStatus("");
    try {
      await apiRequest("/auth/security/mfa/disable", apiJson("POST", {
        password: mfaPassword,
        ...(mfaCode ? { code: mfaCode } : {}),
        ...(mfaRecoveryCode ? { recoveryCode: mfaRecoveryCode } : {}),
      }));
      setRecoveryCodes([]);
      setMfaCode("");
      setMfaRecoveryCode("");
      setMfaStatus((current) => current
        ? { ...current, enabled: false, recoveryCodesRemaining: 0 }
        : { enabled: false, enrolledAt: null, enabledAt: null, recoveryCodesRemaining: 0 });
      setStatus("MFA disabled.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not disable MFA.");
    } finally {
      setBusy("");
    }
  }

  async function regenerateRecoveryCodes(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!window.confirm("Regenerate recovery codes? All current unused codes will stop working.")) return;
    setBusy("recovery-regenerate");
    setError("");
    setStatus("");
    try {
      const result = await apiRequest<{ recoveryCodes: string[] }>(
        "/auth/security/recovery-codes/regenerate",
        apiJson("POST", { password: mfaPassword }),
      );
      setRecoveryCodes(result.recoveryCodes);
      setMfaStatus((current) => current
        ? { ...current, recoveryCodesRemaining: result.recoveryCodes.length }
        : current);
      setStatus("Previous recovery codes were revoked. Save the replacement codes.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not regenerate recovery codes.");
    } finally {
      setBusy("");
    }
  }

  async function revokeSession(familyId: string) {
    if (!window.confirm("Revoke this active session? It will immediately lose protected API access.")) return;
    setBusy(`session:${familyId}`);
    setError("");
    setStatus("");
    try {
      await apiRequest<void>(
        `/auth/security/sessions/${familyId}`,
        apiJson("DELETE"),
      );
      setSessions((current) => current.filter((session) => session.familyId !== familyId));
      setStatus("Session revoked.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not revoke session.");
    } finally {
      setBusy("");
    }
  }

  async function revokeOtherSessions() {
    if (!window.confirm("Revoke every other active session?")) return;
    setBusy("sessions-other");
    setError("");
    setStatus("");
    try {
      const result = await apiRequest<{ revokedCount: number }>(
        "/auth/security/sessions/revoke-other",
        apiJson("POST"),
      );
      setSessions((current) => current.filter((session) => session.current));
      setStatus(`${result.revokedCount} other session${result.revokedCount === 1 ? "" : "s"} revoked.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not revoke other sessions.");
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
          <h3>Multi-factor authentication</h3>
          {mfaStatus?.enabled ? (
            <>
              <p>MFA is enabled. {mfaStatus.recoveryCodesRemaining} recovery codes remain usable.</p>
              <form className="form-grid" onSubmit={(event) => void disableMfa(event)}>
                <label>
                  Current password
                  <input type="password" value={mfaPassword} onChange={(event) => setMfaPassword(event.target.value)} required minLength={1} autoComplete="current-password" />
                </label>
                <label>
                  Authenticator code
                  <input value={mfaCode} onChange={(event) => setMfaCode(event.target.value)} inputMode="numeric" pattern="[0-9]{6}" maxLength={6} />
                </label>
                <label>
                  Or recovery code
                  <input value={mfaRecoveryCode} onChange={(event) => setMfaRecoveryCode(event.target.value)} maxLength={32} />
                </label>
                <button className="button button--outline" type="submit" disabled={busy === "mfa-disable"}>
                  {busy === "mfa-disable" ? "Disabling…" : "Disable MFA"}
                </button>
              </form>
              <form className="form-grid" onSubmit={(event) => void regenerateRecoveryCodes(event)}>
                <label>
                  Current password
                  <input type="password" value={mfaPassword} onChange={(event) => setMfaPassword(event.target.value)} required autoComplete="current-password" />
                </label>
                <button className="button button--outline" type="submit" disabled={busy === "recovery-regenerate"}>
                  {busy === "recovery-regenerate" ? "Regenerating…" : "Regenerate recovery codes"}
                </button>
              </form>
            </>
          ) : (
            <>
              <p>MFA is not enabled.</p>
              {!enrollment ? (
                <form className="form-grid" onSubmit={(event) => void enrollMfa(event)}>
                  <label>
                    Current password
                    <input type="password" value={mfaPassword} onChange={(event) => setMfaPassword(event.target.value)} required autoComplete="current-password" />
                  </label>
                  <button className="button button--primary" type="submit" disabled={busy === "mfa-enroll"}>
                    {busy === "mfa-enroll" ? "Preparing…" : "Set up authenticator"}
                  </button>
                </form>
              ) : (
                <form className="form-grid" onSubmit={(event) => void confirmMfa(event)}>
                  <img src={enrollment.qrDataUrl} alt="NOVAEDGE MFA authenticator QR code" width={240} height={240} />
                  <label>
                    Manual provisioning key
                    <input readOnly value={enrollment.secret} />
                  </label>
                  <label>
                    Six-digit authenticator code
                    <input value={mfaCode} onChange={(event) => setMfaCode(event.target.value)} inputMode="numeric" pattern="[0-9]{6}" minLength={6} maxLength={6} required />
                  </label>
                  <button className="button button--primary" type="submit" disabled={busy === "mfa-confirm"}>
                    {busy === "mfa-confirm" ? "Confirming…" : "Confirm MFA"}
                  </button>
                </form>
              )}
            </>
          )}
          {recoveryCodes.length > 0 && (
            <div className="dashboard-empty">
              <h4>Save these recovery codes now</h4>
              <ul>{recoveryCodes.map((code) => <li key={code}><code>{code}</code></li>)}</ul>
            </div>
          )}
        </div>

        <div className="dashboard-empty">
          <h3>Active sessions</h3>
          {sessions.length === 0 ? (
            <p>No active sessions are available.</p>
          ) : (
            <>
              <table className="dashboard-table">
                <thead><tr><th scope="col">Device / browser</th><th scope="col">Last active</th><th scope="col">Status</th><th scope="col">Action</th></tr></thead>
                <tbody>{sessions.map((session) => (
                  <tr key={session.familyId}>
                    <td>{session.userAgent || "Browser/session metadata unavailable"}{session.ipAddress ? ` — ${session.ipAddress}` : ""}</td>
                    <td>{new Date(session.lastActiveAt).toLocaleString()}</td>
                    <td>{session.current ? "Current session" : session.status}</td>
                    <td>
                      <button
                        className="button button--small button--outline"
                        type="button"
                        disabled={busy === `session:${session.familyId}`}
                        onClick={() => void revokeSession(session.familyId)}
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}</tbody>
              </table>
              <button className="button button--outline" type="button" disabled={busy === "sessions-other"} onClick={() => void revokeOtherSessions()}>
                {busy === "sessions-other" ? "Revoking…" : "Revoke all other sessions"}
              </button>
            </>
          )}
        </div>

        <div className="dashboard-empty">
          <h3>Security event history</h3>
          {securityEvents.length === 0 ? (
            <p>No security events have been recorded.</p>
          ) : (
            <table className="dashboard-table">
              <thead><tr><th scope="col">Event</th><th scope="col">Resource</th><th scope="col">Time</th></tr></thead>
              <tbody>{securityEvents.map((event) => (
                <tr key={event.id}>
                  <td><code>{event.action}</code></td>
                  <td>{event.resourceType}{event.resourceId ? ` / ${event.resourceId}` : ""}</td>
                  <td>{new Date(event.createdAt).toLocaleString()}</td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </div>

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
            <label>
              MFA code (if enabled)
              <input value={resetMfaCode} onChange={(event) => setResetMfaCode(event.target.value)} inputMode="numeric" pattern="[0-9]{6}" maxLength={6} />
            </label>
            <label>
              Or recovery code
              <input value={resetRecoveryCode} onChange={(event) => setResetRecoveryCode(event.target.value)} maxLength={32} />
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
