"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { apiJson, apiRequest } from "@/lib/api";

interface AuthFormProps {
  readonly mode: "login" | "register";
}

export function AuthForm({ mode }: AuthFormProps) {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [otpCode, setOtpCode] = useState("");
  const [otpRequested, setOtpRequested] = useState(false);
  const [mfaCode, setMfaCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const isRegister = mode === "register";

  function navigateAfterAuthentication() {
    const pendingInvitation = window.sessionStorage.getItem(
      "novaedge.organization-invitation-token",
    );
    router.push(
      pendingInvitation
        ? "/organization-invitation/accept"
        : "/dashboard",
    );
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setStatus("");
    setSubmitting(true);
    try {
      const result = await apiRequest<{ verificationRequired?: boolean }>(
        `/auth/${isRegister ? "register" : "login"}`,
        apiJson("POST", {
          email,
          password,
          ...(!isRegister && mfaCode ? { mfaCode } : {}),
          ...(!isRegister && recoveryCode ? { recoveryCode } : {}),
        }),
      );
      if (isRegister && result.verificationRequired) {
        setStatus("Check your email for a verification link before signing in.");
        return;
      }
      navigateAfterAuthentication();
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "The request could not be completed. Try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function requestOtp() {
    setError("");
    setStatus("");
    setSubmitting(true);
    try {
      await apiRequest("/auth/otp/request", apiJson("POST", { email }));
      setOtpRequested(true);
      setStatus("If this account is eligible, an email with a one-time code will arrive.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request an email code.");
    } finally {
      setSubmitting(false);
    }
  }

  async function verifyOtp() {
    setError("");
    setStatus("");
    setSubmitting(true);
    try {
      await apiRequest("/auth/otp/verify", apiJson("POST", {
        email,
        code: otpCode,
        ...(mfaCode ? { mfaCode } : {}),
        ...(recoveryCode ? { recoveryCode } : {}),
      }));
      navigateAfterAuthentication();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not verify the email code.");
    } finally {
      setSubmitting(false);
    }
  }

  async function requestPasswordReset() {
    setError("");
    setStatus("");
    setSubmitting(true);
    try {
      await apiRequest("/auth/password-reset/request", apiJson("POST", { email }));
      setStatus("If this account exists, password-reset instructions will be emailed.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request a password reset.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="section section--white account-page">
      <div className="account-card">
        <p className="eyebrow">{isRegister ? "NOVAEDGE ACCOUNT" : "CUSTOMER ACCESS"}</p>
        <h1>{isRegister ? "Create your account." : "Welcome back."}</h1>
        <p>
          {isRegister
            ? "Create a development account to manage organizations, projects and API keys."
            : "Sign in to your NOVAEDGE development workspace."}
        </p>
        <form className="account-form" onSubmit={submit} aria-busy={submitting}>
          <label htmlFor={`${mode}-email`}>Email address</label>
          <input
            id={`${mode}-email`}
            autoComplete="email"
            type="email"
            required
            maxLength={320}
            value={email}
            onChange={(event) => setEmail(event.target.value)}
          />
          <label htmlFor={`${mode}-password`}>Password</label>
          <input
            id={`${mode}-password`}
            autoComplete={isRegister ? "new-password" : "current-password"}
            type="password"
            required
            minLength={isRegister ? 12 : 1}
            maxLength={128}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
          {isRegister && (
            <p className="account-form__hint">Use at least 12 characters.</p>
          )}
          {!isRegister && (
            <>
              <label htmlFor="login-mfa-code">Authenticator code (if MFA is enabled)</label>
              <input
                id="login-mfa-code"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                value={mfaCode}
                onChange={(event) => setMfaCode(event.target.value)}
              />
              <label htmlFor="login-recovery-code">Recovery code (if needed)</label>
              <input
                id="login-recovery-code"
                maxLength={32}
                value={recoveryCode}
                onChange={(event) => setRecoveryCode(event.target.value)}
              />
            </>
          )}
          {error && <p className="form-alert" role="alert">{error}</p>}
          {status && <p className="account-form__hint" role="status">{status}</p>}
          <button className="button button--primary" type="submit" disabled={submitting}>
            {submitting ? "Please wait…" : isRegister ? "Create account" : "Log in"}
          </button>
        </form>
        {!isRegister && (
          <div className="account-form">
            {!otpRequested ? (
              <button
                className="button button--outline"
                type="button"
                disabled={submitting || !email}
                onClick={requestOtp}
              >
                Email me a sign-in code
              </button>
            ) : (
              <>
                <label htmlFor="login-otp-code">Email one-time code</label>
                <input
                  id="login-otp-code"
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  maxLength={12}
                  value={otpCode}
                  onChange={(event) => setOtpCode(event.target.value)}
                />
                <button
                  className="button button--outline"
                  type="button"
                  disabled={submitting || !otpCode}
                  onClick={verifyOtp}
                >
                  Verify code and sign in
                </button>
              </>
            )}
            <button
              className="button button--outline"
              type="button"
              disabled={submitting || !email}
              onClick={requestPasswordReset}
            >
              Request password reset
            </button>
          </div>
        )}
        <p className="account-form__switch">
          {isRegister ? "Already have an account?" : "New to NOVAEDGE?"}{" "}
          <Link href={isRegister ? "/login" : "/signup"}>
            {isRegister ? "Log in" : "Create an account"}
          </Link>
        </p>
        <p className="account-form__note">
          Email verification, password recovery and email-only sign-in use
          persisted email workflows when delivery is configured.
        </p>
      </div>
    </section>
  );
}
