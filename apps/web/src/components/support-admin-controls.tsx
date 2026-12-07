"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, apiJson, apiRequest } from "@/lib/api";
import { useDashboard } from "@/components/dashboard-context";

type SupportRole = "AGENT" | "SENIOR" | "ADMIN";
type Priority = "LOW" | "NORMAL" | "HIGH" | "URGENT";

interface StaffMember {
  readonly userId: string;
  readonly role: SupportRole;
  readonly active: boolean;
  readonly createdAt: string;
  readonly user: { readonly email: string; readonly emailVerifiedAt: string | null };
}

interface Invitation {
  readonly id: string;
  readonly email: string;
  readonly role: SupportRole;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
  readonly expired: boolean;
}

interface SlaPolicy {
  readonly priority: Priority;
  readonly firstResponseMinutes: number;
  readonly resolutionMinutes: number;
  readonly businessHours: {
    readonly mode: "24x7" | "BUSINESS_HOURS";
    readonly timeZone?: string;
    readonly workingDays?: readonly number[];
    readonly startTime?: string;
    readonly endTime?: string;
    readonly holidays?: readonly string[];
  };
}

const priorities: Priority[] = ["LOW", "NORMAL", "HIGH", "URGENT"];
const weekDays = [
  { day: 1, label: "Monday" },
  { day: 2, label: "Tuesday" },
  { day: 3, label: "Wednesday" },
  { day: 4, label: "Thursday" },
  { day: 5, label: "Friday" },
  { day: 6, label: "Saturday" },
  { day: 7, label: "Sunday" },
];

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "The support administration request failed.";
}

export function SupportAdminControls() {
  const { selectedOrganizationId } = useDashboard();
  const [authorized, setAuthorized] = useState<boolean | null>(null);
  const [staff, setStaff] = useState<readonly StaffMember[]>([]);
  const [invitations, setInvitations] = useState<readonly Invitation[]>([]);
  const [policies, setPolicies] = useState<readonly SlaPolicy[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<SupportRole>("AGENT");
  const [priority, setPriority] = useState<Priority>("NORMAL");
  const [firstResponseMinutes, setFirstResponseMinutes] = useState(240);
  const [resolutionMinutes, setResolutionMinutes] = useState(4_320);
  const [calendarMode, setCalendarMode] = useState<"24x7" | "BUSINESS_HOURS">("24x7");
  const [timeZone, setTimeZone] = useState("UTC");
  const [startTime, setStartTime] = useState("09:00");
  const [endTime, setEndTime] = useState("17:00");
  const [workingDays, setWorkingDays] = useState<readonly number[]>([1, 2, 3, 4, 5]);
  const [holidays, setHolidays] = useState("");
  const [workingStaff, setWorkingStaff] = useState<Record<string, { role: SupportRole; active: boolean }>>({});

  const loadAdminData = useCallback(async () => {
    try {
      const result = await apiRequest<{ staff: StaffMember[]; invitations: Invitation[] }>("/support/internal/staff");
      setStaff(result.staff);
      setInvitations(result.invitations);
      setWorkingStaff(Object.fromEntries(result.staff.map((member) => [
        member.userId,
        { role: member.role, active: member.active },
      ])));
      setAuthorized(true);
      if (selectedOrganizationId) {
        const policyResult = await apiRequest<{ policies: SlaPolicy[] }>(
          `/support/internal/organizations/${selectedOrganizationId}/sla-policies`,
        );
        setPolicies(policyResult.policies);
      } else {
        setPolicies([]);
      }
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 403) {
        setAuthorized(false);
        return;
      }
      setError(messageOf(reason));
    }
  }, [selectedOrganizationId]);

  useEffect(() => {
    setTimeZone(Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC");
  }, []);

  useEffect(() => {
    void loadAdminData();
  }, [loadAdminData]);

  useEffect(() => {
    const policy = policies.find((candidate) => candidate.priority === priority);
    if (!policy) return;
    setFirstResponseMinutes(policy.firstResponseMinutes);
    setResolutionMinutes(policy.resolutionMinutes);
    setCalendarMode(policy.businessHours.mode);
    if (policy.businessHours.mode === "BUSINESS_HOURS") {
      setTimeZone(policy.businessHours.timeZone ?? "UTC");
      setStartTime(policy.businessHours.startTime ?? "09:00");
      setEndTime(policy.businessHours.endTime ?? "17:00");
      setWorkingDays(policy.businessHours.workingDays ?? [1, 2, 3, 4, 5]);
      setHolidays(policy.businessHours.holidays?.join(", ") ?? "");
    }
  }, [policies, priority]);

  async function createInvitation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await apiRequest("/support/internal/staff/invitations", apiJson("POST", { email: inviteEmail, role: inviteRole }));
      setInviteEmail("");
      setNotice("Invitation queued through NOVAEDGE email. The link expires in 48 hours.");
      await loadAdminData();
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setBusy(false);
    }
  }

  async function updateStaff(userId: string) {
    const value = workingStaff[userId];
    if (!value) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(`/support/internal/staff/${userId}`, apiJson("PATCH", value));
      setNotice("Staff access updated and audited.");
      await loadAdminData();
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setBusy(false);
    }
  }

  async function manageInvitation(invitationId: string, action: "resend" | "revoke") {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/support/internal/staff/invitations/${invitationId}${action === "resend" ? "/resend" : ""}`,
        action === "resend" ? apiJson("POST") : apiJson("DELETE"),
      );
      setNotice(action === "resend" ? "A new single-use invitation was queued." : "Invitation revoked.");
      await loadAdminData();
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setBusy(false);
    }
  }

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setBusy(true);
    setError("");
    setNotice("");
    const businessHours = calendarMode === "24x7"
      ? { mode: "24x7" as const }
      : {
          mode: "BUSINESS_HOURS" as const,
          timeZone,
          workingDays,
          startTime,
          endTime,
          holidays: holidays.split(",").map((holiday) => holiday.trim()).filter(Boolean),
        };
    try {
      await apiRequest(
        `/support/internal/organizations/${selectedOrganizationId}/sla-policies`,
        apiJson("PUT", { priority, firstResponseMinutes, resolutionMinutes, businessHours }),
      );
      setNotice("SLA policy saved. Existing ticket deadlines and policy snapshots were not rewritten.");
      await loadAdminData();
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setBusy(false);
    }
  }

  if (authorized === false) return null;

  return (
    <section className="support-admin-controls" aria-label="Support administration">
      {error && <p className="form-alert" role="alert">{error}</p>}
      {notice && <p className="support-admin-controls__notice" role="status">{notice}</p>}
      {authorized === null
        ? <p role="status">Loading support administration…</p>
        : (
          <>
            <section className="support-panel">
              <h2>Staff invitations</h2>
              <p>Only configured bootstrap administrators or active support administrators can invite staff. Invitations expire after 48 hours and are single-use.</p>
              <form className="support-admin-controls__form" onSubmit={(event) => void createInvitation(event)}>
                <label>Email address<input type="email" autoComplete="email" required maxLength={320} value={inviteEmail} onChange={(event) => setInviteEmail(event.target.value)} /></label>
                <label>Role<select value={inviteRole} onChange={(event) => setInviteRole(event.target.value as SupportRole)}>
                  <option value="AGENT">Agent</option><option value="SENIOR">Senior</option><option value="ADMIN">Administrator</option>
                </select></label>
                <button className="button button--primary" disabled={busy}>Send invitation</button>
              </form>
              <h3>Pending and expired invitations</h3>
              {invitations.length === 0
                ? <p>No pending invitation records.</p>
                : invitations.map((invitation) => (
                    <div className="support-admin-controls__row" key={invitation.id}>
                      <span>{invitation.email} · {invitation.role} · {invitation.revokedAt ? "Revoked" : invitation.expired ? "Expired" : `Expires ${new Date(invitation.expiresAt).toLocaleString()}`}</span>
                      {!invitation.revokedAt && <button className="button button--small button--outline" type="button" disabled={busy} onClick={() => void manageInvitation(invitation.id, "resend")}>Resend</button>}
                      {!invitation.revokedAt && !invitation.expired && <button className="button button--small button--outline" type="button" disabled={busy} onClick={() => void manageInvitation(invitation.id, "revoke")}>Revoke</button>}
                    </div>
                  ))}
            </section>

            <section className="support-panel">
              <h2>Staff access</h2>
              {staff.length === 0
                ? <p>No support staff has activated an invitation.</p>
                : staff.map((member) => {
                    const current = workingStaff[member.userId] ?? { role: member.role, active: member.active };
                    return (
                      <div className="support-admin-controls__staff" key={member.userId}>
                        <strong>{member.user.email}</strong>
                        <label>Role<select value={current.role} onChange={(event) => setWorkingStaff((value) => ({
                          ...value,
                          [member.userId]: { ...current, role: event.target.value as SupportRole },
                        }))}>
                          <option value="AGENT">Agent</option><option value="SENIOR">Senior</option><option value="ADMIN">Administrator</option>
                        </select></label>
                        <label className="support-admin-controls__checkbox"><input type="checkbox" checked={current.active} onChange={(event) => setWorkingStaff((value) => ({
                          ...value,
                          [member.userId]: { ...current, active: event.target.checked },
                        }))} />Active</label>
                        <button className="button button--small button--outline" type="button" disabled={busy} onClick={() => void updateStaff(member.userId)}>Save access</button>
                      </div>
                    );
                  })}
            </section>

            <section className="support-panel">
              <h2>Business-hours SLA</h2>
              {!selectedOrganizationId
                ? <p>Select an organization to configure its SLA policy.</p>
                : (
                  <form className="support-admin-controls__form" onSubmit={(event) => void savePolicy(event)}>
                    <label>Priority<select value={priority} onChange={(event) => setPriority(event.target.value as Priority)}>
                      {priorities.map((value) => <option key={value} value={value}>{value}</option>)}
                    </select></label>
                    <label>First-response target (minutes)<input type="number" min={1} max={43200} required value={firstResponseMinutes} onChange={(event) => setFirstResponseMinutes(Number(event.target.value))} /></label>
                    <label>Resolution target (minutes)<input type="number" min={1} max={129600} required value={resolutionMinutes} onChange={(event) => setResolutionMinutes(Number(event.target.value))} /></label>
                    <label>Calendar<select value={calendarMode} onChange={(event) => setCalendarMode(event.target.value as typeof calendarMode)}>
                      <option value="24x7">24×7</option><option value="BUSINESS_HOURS">Business hours</option>
                    </select></label>
                    {calendarMode === "BUSINESS_HOURS" && <>
                      <label>Organization/team time zone<input required maxLength={100} value={timeZone} onChange={(event) => setTimeZone(event.target.value)} /></label>
                      <label>Daily opening time<input type="time" required value={startTime} onChange={(event) => setStartTime(event.target.value)} /></label>
                      <label>Daily closing time<input type="time" required value={endTime} onChange={(event) => setEndTime(event.target.value)} /></label>
                      <fieldset className="support-admin-controls__days"><legend>Working days</legend>
                        {weekDays.map(({ day, label }) => <label key={day}><input type="checkbox" checked={workingDays.includes(day)} onChange={(event) => setWorkingDays((current) => event.target.checked
                          ? [...current, day].sort((a, b) => a - b)
                          : current.filter((value) => value !== day))} />{label}</label>)}
                      </fieldset>
                      <label>Holiday dates (YYYY-MM-DD, comma-separated)<input placeholder="2026-12-25, 2027-01-01" value={holidays} onChange={(event) => setHolidays(event.target.value)} /></label>
                    </>}
                    <button className="button button--primary" disabled={busy || (calendarMode === "BUSINESS_HOURS" && workingDays.length === 0)}>Save SLA policy</button>
                  </form>
                )}
            </section>
          </>
        )}
    </section>
  );
}
