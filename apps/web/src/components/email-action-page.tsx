"use client";

import Link from "next/link";
import { useEffect, useState, type FormEvent } from "react";
import { apiJson, apiRequest } from "@/lib/api";

type EmailAction = "verify-email" | "verify-email-change" | "password-reset";

interface EmailActionPageProps {
  readonly action: EmailAction;
}

const actionDetails: Record<EmailAction, { title: string; endpoint: string }> = {
  "verify-email": {
    title: "Verify your email address",
    endpoint: "/auth/verify-email",
  },
  "verify-email-change": {
    title: "Confirm your new email address",
    endpoint: "/auth/email-change/confirm",
  },
  "password-reset": {
    title: "Choose a new password",
    endpoint: "/auth/password-reset/confirm",
  },
};

export function EmailActionPage({ action }: EmailActionPageProps) {
  const [token, setToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    setToken(new URLSearchParams(window.location.search).get("token") ?? "");
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    setStatus("");
    try {
      await apiRequest(
        actionDetails[action].endpoint,
        apiJson(
          "POST",
          action === "password-reset" ? { token, newPassword } : { token },
        ),
      );
      setStatus(
        action === "password-reset"
          ? "Password reset complete. You can now sign in."
          : "Email address verified successfully. You can now sign in.",
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The email action could not be completed.");
    } finally {
      setSubmitting(false);
    }
  }

  const details = actionDetails[action];

  return (
    <section className="section section--white account-page">
      <div className="account-card">
        <p className="eyebrow">NOVAEDGE ACCOUNT</p>
        <h1>{details.title}</h1>
        <p>
          {token
            ? "This one-time link is handled by NOVAEDGE and cannot be reused after success."
            : "The link is missing its token. Open the latest message or request a new one."}
        </p>
        <form className="account-form" onSubmit={submit}>
          {action === "password-reset" && (
            <>
              <label htmlFor="reset-new-password">New password</label>
              <input
                id="reset-new-password"
                type="password"
                autoComplete="new-password"
                minLength={12}
                maxLength={128}
                required
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
              />
            </>
          )}
          {error && <p className="form-alert" role="alert">{error}</p>}
          {status && <p className="form-success" role="status">{status}</p>}
          <button
            className="button button--primary"
            type="submit"
            disabled={!token || submitting}
          >
            {submitting ? "Please wait…" : action === "password-reset" ? "Reset password" : "Verify email"}
          </button>
        </form>
        <p className="account-form__switch"><Link href="/login">Return to sign in</Link></p>
      </div>
    </section>
  );
}
