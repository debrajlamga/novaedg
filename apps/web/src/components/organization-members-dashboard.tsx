"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

type MemberRole = "owner" | "admin" | "developer" | "viewer";
type AssignableRole = Exclude<MemberRole, "owner">;
type InvitationStatus = "pending" | "accepted" | "revoked" | "expired";

interface OrganizationMember {
  readonly userId: string;
  readonly email: string;
  readonly role: MemberRole;
  readonly createdAt: string;
}

interface OrganizationInvitation {
  readonly id: string;
  readonly email: string;
  readonly role: AssignableRole;
  readonly status: InvitationStatus;
  readonly expiresAt: string;
  readonly createdAt: string;
}

export function OrganizationMembersDashboard() {
  const { organizations, selectedOrganizationId, user, refreshOrganizations } =
    useDashboard();
  const organization = organizations.find(
    (entry) => entry.id === selectedOrganizationId,
  );
  const isOwner = organization?.role === "owner";
  const [members, setMembers] = useState<readonly OrganizationMember[]>([]);
  const [invitations, setInvitations] = useState<readonly OrganizationInvitation[]>([]);
  const [roleDrafts, setRoleDrafts] = useState<Record<string, MemberRole>>({});
  const [email, setEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<AssignableRole>("viewer");
  const [transferTargetId, setTransferTargetId] = useState("");
  const [confirmationSlug, setConfirmationSlug] = useState("");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState("");
  const [membersLoadError, setMembersLoadError] = useState("");
  const [invitationsLoadError, setInvitationsLoadError] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");

  useEffect(() => {
    let active = true;
    setMembers([]);
    setInvitations([]);
    setMembersLoadError("");
    setInvitationsLoadError("");
    setError("");
    setStatus("");
    if (!selectedOrganizationId) return () => { active = false; };

    setLoading(true);
    async function load() {
      const [memberResult, invitationResult] = await Promise.allSettled([
        apiRequest<{ members: OrganizationMember[] }>(
          `/organizations/${selectedOrganizationId}/members`,
        ),
        isOwner
          ? apiRequest<{ invitations: OrganizationInvitation[] }>(
              `/organizations/${selectedOrganizationId}/invitations`,
            )
          : Promise.resolve({ invitations: [] }),
      ]);
      if (!active) return;
      if (memberResult.status === "fulfilled") {
        setMembers(memberResult.value.members);
        setRoleDrafts(Object.fromEntries(
          memberResult.value.members.map((member) => [member.userId, member.role]),
        ));
      } else {
        setMembersLoadError(
          memberResult.reason instanceof Error
            ? memberResult.reason.message
            : "Could not load organization members.",
        );
      }
      if (invitationResult.status === "fulfilled") {
        setInvitations(invitationResult.value.invitations);
      } else {
        setInvitationsLoadError(
          invitationResult.reason instanceof Error
            ? invitationResult.reason.message
            : "Could not load organization invitations.",
        );
      }
      setLoading(false);
    }
    void load();
    return () => { active = false; };
  }, [selectedOrganizationId, isOwner]);

  async function refreshMembership() {
    if (!selectedOrganizationId) return;
    const memberResult = await apiRequest<{ members: OrganizationMember[] }>(
      `/organizations/${selectedOrganizationId}/members`,
    );
    setMembers(memberResult.members);
    setRoleDrafts(Object.fromEntries(
      memberResult.members.map((member) => [member.userId, member.role]),
    ));
    if (organization?.role === "owner") {
      const invitationResult = await apiRequest<{ invitations: OrganizationInvitation[] }>(
        `/organizations/${selectedOrganizationId}/invitations`,
      );
      setInvitations(invitationResult.invitations);
    }
  }

  async function inviteMember(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setError("");
    setStatus("");
    setBusy("invite");
    try {
      const result = await apiRequest<{
        delivery: "queued";
      }>(
        `/organizations/${selectedOrganizationId}/invitations`,
        apiJson("POST", { email, role: inviteRole.toUpperCase() }),
      );
      setEmail("");
      await refreshMembership();
      setStatus(
        result.delivery === "queued"
          ? "Invitation queued for email delivery; delivery is not confirmed."
          : "Invitation created.",
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not invite this member.");
    } finally {
      setBusy("");
    }
  }

  async function updateRole(member: OrganizationMember) {
    if (!selectedOrganizationId || member.role === "owner") return;
    setError("");
    setStatus("");
    setBusy(`role:${member.userId}`);
    try {
      await apiRequest(
        `/organizations/${selectedOrganizationId}/members/${member.userId}`,
        apiJson("PATCH", { role: (roleDrafts[member.userId] ?? member.role).toUpperCase() }),
      );
      await refreshMembership();
      setStatus(`Updated ${member.email}'s organization role.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update the member role.");
    } finally {
      setBusy("");
    }
  }

  async function removeMember(member: OrganizationMember) {
    if (!selectedOrganizationId || member.role === "owner") return;
    if (!window.confirm(`Remove ${member.email} from ${organization?.name ?? "this organization"}?`)) {
      return;
    }
    setError("");
    setStatus("");
    setBusy(`remove:${member.userId}`);
    try {
      await apiRequest<void>(
        `/organizations/${selectedOrganizationId}/members/${member.userId}`,
        apiJson("DELETE"),
      );
      await refreshMembership();
      setStatus(`${member.email} was removed from the organization.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not remove this member.");
    } finally {
      setBusy("");
    }
  }

  async function revokeInvitation(invitation: OrganizationInvitation) {
    if (!selectedOrganizationId) return;
    if (!window.confirm(`Revoke the pending invitation for ${invitation.email}?`)) {
      return;
    }
    setError("");
    setStatus("");
    setBusy(`revoke:${invitation.id}`);
    try {
      await apiRequest<void>(
        `/organizations/${selectedOrganizationId}/invitations/${invitation.id}`,
        apiJson("DELETE"),
      );
      await refreshMembership();
      setStatus(`Invitation for ${invitation.email} was revoked.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not revoke this invitation.");
    } finally {
      setBusy("");
    }
  }

  async function transferOwnership(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId || !organization || !transferTargetId) return;
    if (!window.confirm(
      `Transfer ownership of ${organization.name}? You will become an Admin. This change is immediate.`,
    )) {
      return;
    }
    setError("");
    setStatus("");
    setBusy("transfer");
    try {
      await apiRequest(
        `/organizations/${selectedOrganizationId}/ownership-transfer`,
        apiJson("POST", {
          newOwnerUserId: transferTargetId,
          organizationSlug: confirmationSlug,
        }),
      );
      await refreshOrganizations();
      const memberResult = await apiRequest<{ members: OrganizationMember[] }>(
        `/organizations/${selectedOrganizationId}/members`,
      );
      setMembers(memberResult.members);
      setInvitations([]);
      setConfirmationSlug("");
      setStatus("Ownership transferred. Your role is now Admin.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not transfer ownership.");
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="dashboard-page">
      <header className="dashboard-page__heading">
        <p className="eyebrow">ORGANIZATION ACCESS</p>
        <h1>Members &amp; invitations</h1>
        <p>Review organization membership and manage access for the selected organization.</p>
      </header>

      {!organization ? (
        <section className="dashboard-card">
          <h2>Select an organization</h2>
          <p>Choose an organization from the dashboard header to view its members.</p>
        </section>
      ) : (
        <>
          <section className="dashboard-card">
            <div className="dashboard-card__heading">
              <h2>{organization.name}</h2>
              <span className="dashboard-badge">{organization.role}</span>
            </div>
            <p>Membership changes apply only to this organization.</p>
            {loading ? (
              <p role="status">Loading members…</p>
            ) : membersLoadError ? null : members.length === 0 ? (
              <p>No organization members are available.</p>
            ) : (
              <div className="dashboard-table-wrap">
                <table className="dashboard-table">
                  <thead>
                    <tr>
                      <th scope="col">Member</th>
                      <th scope="col">Role</th>
                      <th scope="col">Status</th>
                      <th scope="col">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {members.map((member) => (
                      <tr key={member.userId}>
                        <td>{member.email}{member.userId === user?.id ? " (you)" : ""}</td>
                        <td>
                          {member.role === "owner" || !isOwner ? (
                            member.role
                          ) : (
                            <label>
                              <span className="visually-hidden">Role for {member.email}</span>
                              <select
                                aria-label={`Role for ${member.email}`}
                                value={roleDrafts[member.userId] ?? member.role}
                                onChange={(event) => setRoleDrafts((current) => ({
                                  ...current,
                                  [member.userId]: event.target.value as AssignableRole,
                                }))}
                              >
                                <option value="admin">Admin</option>
                                <option value="developer">Developer</option>
                                <option value="viewer">Viewer</option>
                              </select>
                            </label>
                          )}
                        </td>
                        <td>Active</td>
                        <td>
                          {isOwner && member.role !== "owner" ? (
                            <div className="dashboard-actions">
                              <button
                                className="button button--small button--outline"
                                type="button"
                                disabled={busy !== ""}
                                onClick={() => void updateRole(member)}
                              >
                                {busy === `role:${member.userId}` ? "Saving…" : "Save role"}
                              </button>
                              <button
                                className="button button--small button--outline"
                                type="button"
                                disabled={busy !== ""}
                                onClick={() => void removeMember(member)}
                              >
                                {busy === `remove:${member.userId}` ? "Removing…" : "Remove"}
                              </button>
                            </div>
                          ) : member.role === "owner" ? (
                            "Protected owner"
                          ) : (
                            "Read only"
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {isOwner && (
            <>
              <section className="dashboard-card">
                <h2>Invite a member</h2>
                <p>Invitations expire after 48 hours and can grant Admin, Developer, or Viewer access. Ownership is never assigned by invitation.</p>
                <form className="dashboard-form" onSubmit={inviteMember}>
                  <label htmlFor="organization-invite-email">Email address</label>
                  <input
                    id="organization-invite-email"
                    type="email"
                    autoComplete="email"
                    required
                    maxLength={320}
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                  />
                  <label htmlFor="organization-invite-role">Organization role</label>
                  <select
                    id="organization-invite-role"
                    value={inviteRole}
                    onChange={(event) => setInviteRole(event.target.value as AssignableRole)}
                  >
                    <option value="viewer">Viewer</option>
                    <option value="developer">Developer</option>
                    <option value="admin">Admin</option>
                  </select>
                  <button className="button button--primary" type="submit" disabled={busy !== ""}>
                    {busy === "invite" ? "Sending…" : "Send invitation"}
                  </button>
                </form>
              </section>

              <section className="dashboard-card">
                <h2>Pending and past invitations</h2>
                {invitationsLoadError ? null : invitations.length === 0 ? (
                  <p>No invitations have been created.</p>
                ) : (
                  <div className="dashboard-table-wrap">
                    <table className="dashboard-table">
                      <thead>
                        <tr>
                          <th scope="col">Email</th>
                          <th scope="col">Role</th>
                          <th scope="col">Status</th>
                          <th scope="col">Expires</th>
                          <th scope="col">Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {invitations.map((invitation) => (
                          <tr key={invitation.id}>
                            <td>{invitation.email}</td>
                            <td>{invitation.role}</td>
                            <td><span className={`dashboard-badge dashboard-badge--${invitation.status}`}>{invitation.status}</span></td>
                            <td>{new Date(invitation.expiresAt).toLocaleString()}</td>
                            <td>
                              {invitation.status === "pending" ? (
                                <button
                                  className="button button--small button--outline"
                                  type="button"
                                  disabled={busy !== ""}
                                  onClick={() => void revokeInvitation(invitation)}
                                >
                                  {busy === `revoke:${invitation.id}` ? "Revoking…" : "Revoke"}
                                </button>
                              ) : "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <section className="dashboard-card">
                <h2>Transfer ownership</h2>
                <p>The selected member becomes Owner and you become Admin. Type the organization identifier and confirm to continue.</p>
                <form className="dashboard-form" onSubmit={transferOwnership}>
                  <label htmlFor="ownership-transfer-target">New owner</label>
                  <select
                    id="ownership-transfer-target"
                    required
                    value={transferTargetId}
                    onChange={(event) => setTransferTargetId(event.target.value)}
                  >
                    <option value="">Select an active member</option>
                    {members.filter((member) => member.role !== "owner").map((member) => (
                      <option key={member.userId} value={member.userId}>{member.email}</option>
                    ))}
                  </select>
                  <label htmlFor="ownership-transfer-slug">Type {organization.slug} to confirm</label>
                  <input
                    id="ownership-transfer-slug"
                    required
                    autoComplete="off"
                    value={confirmationSlug}
                    onChange={(event) => setConfirmationSlug(event.target.value)}
                  />
                  <button
                    className="button button--outline"
                    type="submit"
                    disabled={busy !== "" || members.every((member) => member.role === "owner")}
                  >
                    {busy === "transfer" ? "Transferring…" : "Transfer ownership"}
                  </button>
                </form>
              </section>
            </>
          )}
        </>
      )}
      {membersLoadError && <p className="form-alert" role="alert">{membersLoadError}</p>}
      {invitationsLoadError && <p className="form-alert" role="alert">{invitationsLoadError}</p>}
      {error && <p className="form-alert" role="alert">{error}</p>}
      {status && <p className="form-success" role="status">{status}</p>}
    </div>
  );
}
