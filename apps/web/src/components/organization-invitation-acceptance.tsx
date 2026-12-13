"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ApiError, apiJson, apiRequest } from "@/lib/api";

const invitationTokenKey = "novaedge.organization-invitation-token";

interface InvitationPreview {
  readonly organizationId: string;
  readonly organizationName: string;
  readonly organizationSlug: string;
  readonly role: string;
}

export function OrganizationInvitationAcceptance() {
  const router = useRouter();
  const [token, setToken] = useState("");
  const [authenticated, setAuthenticated] = useState<boolean | null>(null);
  const [invitation, setInvitation] = useState<InvitationPreview | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const fragment = new URLSearchParams(window.location.hash.slice(1));
    const tokenFromLink = fragment.get("token") ?? "";
    const storedToken = window.sessionStorage.getItem(invitationTokenKey) ?? "";
    const nextToken = /^[A-Za-z0-9_-]{43}$/.test(tokenFromLink)
      ? tokenFromLink
      : storedToken;
    window.history.replaceState(null, "", window.location.pathname);
    if (nextToken) {
      window.sessionStorage.setItem(invitationTokenKey, nextToken);
      setToken(nextToken);
    } else {
      setError("This invitation link is missing a valid token.");
    }
  }, []);

  useEffect(() => {
    if (!token) return;
    let active = true;
    setAuthenticated(null);
    setError("");
    apiRequest("/auth/me")
      .then(() => {
        if (active) setAuthenticated(true);
      })
      .catch((reason: unknown) => {
        if (!active) return;
        if (reason instanceof ApiError && reason.status === 401) {
          setAuthenticated(false);
        } else {
          setError(reason instanceof Error ? reason.message : "Could not check the current session.");
        }
      });
    return () => { active = false; };
  }, [token]);

  useEffect(() => {
    if (!token || authenticated !== true) return;
    let active = true;
    apiRequest<{ invitation: InvitationPreview }>(
      "/organizations/invitations/preview",
      apiJson("POST", { token }),
    )
      .then((result) => {
        if (active) setInvitation(result.invitation);
      })
      .catch((reason: unknown) => {
        if (!active) return;
        setError(reason instanceof Error ? reason.message : "Could not load this invitation.");
        if (reason instanceof ApiError && [404, 409].includes(reason.status)) {
          window.sessionStorage.removeItem(invitationTokenKey);
          setToken("");
        }
      });
    return () => { active = false; };
  }, [authenticated, token]);

  async function acceptInvitation() {
    if (!token) return;
    setError("");
    setBusy(true);
    try {
      await apiRequest(
        "/organizations/invitations/accept",
        apiJson("POST", { token }),
      );
      window.sessionStorage.removeItem(invitationTokenKey);
      setToken("");
      router.push("/dashboard/organization");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not accept this invitation.");
      if (reason instanceof ApiError && [404, 409].includes(reason.status)) {
        window.sessionStorage.removeItem(invitationTokenKey);
        setToken("");
      }
    } finally {
      setBusy(false);
    }
  }

  async function signOutForAnotherAccount() {
    setError("");
    setBusy(true);
    try {
      await apiRequest<void>("/auth/logout", apiJson("POST"));
      setAuthenticated(false);
      setInvitation(null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not log out.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="account-page">
      <section className="account-card" aria-busy={busy}>
        <p className="eyebrow">ORGANIZATION INVITATION</p>
        <h1>Review your invitation.</h1>
        {authenticated === null && token && !error && <p role="status">Checking your session…</p>}
        {authenticated === false && token && (
          <>
            <p>Sign in with the invited, verified email address to review and accept this invitation.</p>
            <Link className="button button--primary" href="/login">Sign in to continue</Link>
          </>
        )}
        {authenticated === true && invitation && (
          <>
            <p>
              You were invited to <strong>{invitation.organizationName}</strong> as a{" "}
              <strong>{invitation.role}</strong>.
            </p>
            <button
              className="button button--primary"
              type="button"
              disabled={busy}
              onClick={() => void acceptInvitation()}
            >
              {busy ? "Accepting…" : "Accept invitation"}
            </button>
            <button
              className="button button--outline"
              type="button"
              disabled={busy}
              onClick={() => {
                window.sessionStorage.removeItem(invitationTokenKey);
                setToken("");
                setInvitation(null);
                setError("Invitation not accepted.");
              }}
            >
              Decline
            </button>
            <button
              className="button button--outline"
              type="button"
              disabled={busy}
              onClick={() => void signOutForAnotherAccount()}
            >
              Sign out and use another account
            </button>
          </>
        )}
        {error && <p className="form-alert" role="alert">{error}</p>}
      </section>
    </main>
  );
}
