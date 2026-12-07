"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiBlob, apiJson, apiRequest } from "@/lib/api";
import { SupportAdminControls } from "@/components/support-admin-controls";

type TicketStatus =
  | "OPEN"
  | "IN_PROGRESS"
  | "WAITING_FOR_CUSTOMER"
  | "WAITING_FOR_SUPPORT"
  | "RESOLVED"
  | "CLOSED";
type Priority = "LOW" | "NORMAL" | "HIGH" | "URGENT";

interface Ticket {
  readonly id: string;
  readonly organizationId?: string;
  readonly ticketNumber: string;
  readonly category: string;
  readonly priority: Priority;
  readonly status: TicketStatus;
  readonly subject: string;
  readonly createdAt: string;
  readonly updatedAt?: string;
  readonly firstResponseDueAt?: string | null;
  readonly resolutionDueAt?: string | null;
  readonly firstResponseAt?: string | null;
  readonly resolvedAt?: string | null;
  readonly assignedToId?: string | null;
  readonly teamId?: string | null;
}

interface Message {
  readonly id: string;
  readonly body: string;
  readonly senderId: string;
  readonly isInternal: boolean;
  readonly createdAt: string;
  readonly attachments: readonly {
    readonly id: string;
    readonly filename: string;
    readonly mediaType: string;
    readonly sizeBytes: number;
    readonly scanStatus: "PENDING" | "SCANNING" | "CLEAN" | "INFECTED" | "ERROR";
    readonly scannedAt: string | null;
  }[];
}

interface TicketDetail {
  readonly ticket: Ticket & {
    readonly messages: readonly Message[];
    readonly auditEvents?: readonly { readonly action: string; readonly createdAt: string }[];
    readonly slaEvents?: readonly { readonly type: string; readonly dueAt: string; readonly recordedAt: string }[];
  };
}

const categories = ["TECHNICAL", "DNS", "CDN", "SECURITY", "BILLING", "ACCOUNT", "OTHER"];
const statuses: TicketStatus[] = ["OPEN", "IN_PROGRESS", "WAITING_FOR_CUSTOMER", "WAITING_FOR_SUPPORT", "RESOLVED", "CLOSED"];
const priorities: Priority[] = ["LOW", "NORMAL", "HIGH", "URGENT"];
const attachmentTypes = new Set(["application/pdf", "image/png", "image/jpeg", "text/plain"]);

async function encodeAttachments(files: readonly File[]) {
  if (files.length > 3) throw new Error("Attach no more than three files.");
  return Promise.all(files.map(async (file) => {
    if (!attachmentTypes.has(file.type) || file.size < 4 || file.size > 512_000) {
      throw new Error("Attachments must be PDF, PNG, JPEG or plain text and no larger than 500 KiB.");
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    const chunks: string[] = [];
    for (let offset = 0; offset < bytes.length; offset += 32_768) {
      chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + 32_768)));
    }
    return { filename: file.name, mediaType: file.type, contentBase64: btoa(chunks.join("")) };
  }));
}

function label(value: string): string {
  return value.toLowerCase().replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : "The support request failed.";
}

function elapsedLabel(timestamp: string): string {
  const minutes = Math.max(0, Math.floor((Date.now() - new Date(timestamp).getTime()) / 60_000));
  if (minutes < 60) return `${minutes}m`;
  if (minutes < 1_440) return `${Math.floor(minutes / 60)}h`;
  return `${Math.floor(minutes / 1_440)}d`;
}

function deadlineLabel(timestamp: string | null | undefined): string {
  if (!timestamp) return "not set";
  const minutes = Math.floor((new Date(timestamp).getTime() - Date.now()) / 60_000);
  const magnitude = Math.abs(minutes);
  const duration = magnitude < 60
    ? `${magnitude}m`
    : magnitude < 1_440
      ? `${Math.floor(magnitude / 60)}h`
      : `${Math.floor(magnitude / 1_440)}d`;
  return minutes < 0 ? `overdue ${duration}` : `in ${duration}`;
}

export function SupportDashboard({ internal = false }: { readonly internal?: boolean }) {
  const { selectedOrganizationId } = useDashboard();
  const [tickets, setTickets] = useState<readonly Ticket[]>([]);
  const [selected, setSelected] = useState<TicketDetail | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [ticketsLoading, setTicketsLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [slaFilter, setSlaFilter] = useState("");
  const [assignedFilter, setAssignedFilter] = useState("");
  const [teamFilter, setTeamFilter] = useState("");
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [category, setCategory] = useState("TECHNICAL");
  const [priority, setPriority] = useState<Priority>("NORMAL");
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [reply, setReply] = useState("");
  const [note, setNote] = useState("");
  const [ticketFiles, setTicketFiles] = useState<readonly File[]>([]);
  const [replyFiles, setReplyFiles] = useState<readonly File[]>([]);
  const [agents, setAgents] = useState<readonly { userId: string; role: string; user: { email: string } }[]>([]);
  const [teams, setTeams] = useState<readonly { id: string; name: string; organizationId?: string }[]>([]);

  const loadTickets = useCallback(async () => {
    setTicketsLoading(true);
    try {
      const query = new URLSearchParams({ limit: "25" });
      if (search) query.set("search", search);
      if (statusFilter) query.set("status", statusFilter);
      if (categoryFilter) query.set("category", categoryFilter);
      if (priorityFilter) query.set("priority", priorityFilter);
      if (internal && slaFilter) query.set("sla", slaFilter);
      if (internal && assignedFilter) query.set("assignedToId", assignedFilter);
      if (internal && teamFilter) query.set("teamId", teamFilter);
      const cursor = cursorStack.at(-1);
      if (cursor) query.set("cursor", cursor);
      const path = internal
        ? `/support/internal/tickets?${query}`
        : selectedOrganizationId
          ? `/organizations/${selectedOrganizationId}/support/tickets?${query}`
          : "";
      if (!path) {
        setTickets([]);
        return;
      }
      const result = await apiRequest<{ tickets: Ticket[]; nextCursor: string | null }>(path);
      setTickets(result.tickets);
      setNextCursor(result.nextCursor);
      setError("");
    } catch (reason) {
      setError(errorText(reason));
    } finally {
      setTicketsLoading(false);
    }
  }, [assignedFilter, categoryFilter, cursorStack, internal, priorityFilter, search, selectedOrganizationId, slaFilter, statusFilter, teamFilter]);

  const loadAgents = useCallback(async () => {
    if (!internal) return;
    try {
      const result = await apiRequest<{ agents: typeof agents }>("/support/internal/agents");
      setAgents(result.agents);
      const teamResult = await apiRequest<{ teams: typeof teams }>("/support/internal/teams");
      setTeams(teamResult.teams);
    } catch (reason) {
      setError(errorText(reason));
    }
  }, [internal]);

  useEffect(() => {
    void loadTickets();
    void loadAgents();
  }, [loadAgents, loadTickets]);

  async function openTicket(ticket: Ticket) {
    setError("");
    try {
      const result = internal
        ? await apiRequest<TicketDetail>(`/support/internal/tickets/${ticket.id}`)
        : selectedOrganizationId
          ? await apiRequest<TicketDetail>(`/organizations/${selectedOrganizationId}/support/tickets/${ticket.id}`)
          : null;
      setSelected(result);
    } catch (reason) {
      setError(errorText(reason));
    }
  }

  async function createTicket(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setBusy(true);
    setError("");
    try {
      const result = await apiRequest<{ ticket: { id: string }; notificationQueued: boolean }>(
        `/organizations/${selectedOrganizationId}/support/tickets`,
        apiJson("POST", {
          category,
          priority,
          subject,
          body,
          idempotencyKey: crypto.randomUUID(),
          attachments: await encodeAttachments(ticketFiles),
        }),
      );
      setSubject("");
      setBody("");
      setTicketFiles([]);
      setCursorStack([]);
      await loadTickets();
      const ticket = tickets.find((item) => item.id === result.ticket.id);
      if (ticket) await openTicket(ticket);
    } catch (reason) {
      setError(errorText(reason));
    } finally {
      setBusy(false);
    }
  }

  async function submitMessage(text: string, isInternal: boolean) {
    if (!selected) return;
    setBusy(true);
    setError("");
    try {
      const base = internal
        ? `/support/internal/tickets/${selected.ticket.id}`
        : `/organizations/${selectedOrganizationId}/support/tickets/${selected.ticket.id}`;
      await apiRequest(`${base}/${isInternal ? "notes" : "replies"}`, apiJson("POST", {
        body: text,
        idempotencyKey: crypto.randomUUID(),
        ...(isInternal ? {} : { attachments: await encodeAttachments(replyFiles) }),
      }));
      if (isInternal) setNote("");
      else {
        setReply("");
        setReplyFiles([]);
      }
      await openTicket(selected.ticket);
      await loadTickets();
    } catch (reason) {
      setError(errorText(reason));
    } finally {
      setBusy(false);
    }
  }

  async function updateTicket(field: "status" | "priority", value: string) {
    if (!selected) return;
    try {
      await apiRequest(`/support/internal/tickets/${selected.ticket.id}/${field}`, apiJson("PATCH", { [field]: value }));
      await openTicket(selected.ticket);
      await loadTickets();
    } catch (reason) {
      setError(errorText(reason));
    }
  }

  async function assign(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected) return;
    const form = new FormData(event.currentTarget);
    try {
      await apiRequest(`/support/internal/tickets/${selected.ticket.id}/assignment`, apiJson("PATCH", {
        assignedToId: form.get("assignedToId") || null,
        teamId: form.get("teamId") || null,
      }));
      await openTicket(selected.ticket);
    } catch (reason) {
      setError(errorText(reason));
    }
  }

  async function escalate() {
    if (!selected) return;
    const reason = window.prompt("Escalation reason");
    if (!reason) return;
    try {
      await apiRequest(`/support/internal/tickets/${selected.ticket.id}/escalations`, apiJson("POST", { reason }));
      await openTicket(selected.ticket);
    } catch (issue) {
      setError(errorText(issue));
    }
  }

  async function downloadAttachment(id: string, filename: string) {
    try {
      const blob = await apiBlob(`/support/attachments/${id}`);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (reason) {
      setError(errorText(reason));
    }
  }

  return (
    <section className="support-dashboard" aria-labelledby="support-title">
      <header className="support-dashboard__header">
        <div>
          <p className="support-dashboard__eyebrow">{internal ? "NOVAEDGE STAFF" : "CUSTOMER SUPPORT"}</p>
          <h1 id="support-title">{internal ? "Support desk" : "Support tickets"}</h1>
          <p>{internal ? "Review and respond to persisted customer requests." : "Create a ticket and follow updates from NOVAEDGE support staff."}</p>
        </div>
        <div className="support-dashboard__filters">
          <label className="support-dashboard__search">
            <span>Search tickets</span>
            <input value={search} onChange={(event) => { setCursorStack([]); setSearch(event.target.value); }} />
          </label>
          <label><span>Status</span><select value={statusFilter} onChange={(event) => { setCursorStack([]); setStatusFilter(event.target.value); }}>
            <option value="">All statuses</option>{statuses.map((item) => <option key={item} value={item}>{label(item)}</option>)}
          </select></label>
          <label><span>Category</span><select value={categoryFilter} onChange={(event) => { setCursorStack([]); setCategoryFilter(event.target.value); }}>
            <option value="">All categories</option>{categories.map((item) => <option key={item} value={item}>{label(item)}</option>)}
          </select></label>
          <label><span>Priority</span><select value={priorityFilter} onChange={(event) => { setCursorStack([]); setPriorityFilter(event.target.value); }}>
            <option value="">All priorities</option>{priorities.map((item) => <option key={item} value={item}>{label(item)}</option>)}
          </select></label>
          {internal && <label><span>SLA</span><select value={slaFilter} onChange={(event) => { setCursorStack([]); setSlaFilter(event.target.value); }}>
            <option value="">All SLA states</option><option value="ON_TRACK">On track</option><option value="WARNING">Warning</option><option value="BREACHED">Breached</option>
          </select></label>}
          {internal && <label><span>Assigned agent</span><select value={assignedFilter} onChange={(event) => { setCursorStack([]); setAssignedFilter(event.target.value); }}>
            <option value="">All agents</option>{agents.map((agent) => <option key={agent.userId} value={agent.userId}>{agent.user.email}</option>)}
          </select></label>}
          {internal && <label><span>Support team</span><select value={teamFilter} onChange={(event) => { setCursorStack([]); setTeamFilter(event.target.value); }}>
            <option value="">All teams</option>{teams.map((team) => <option key={team.id} value={team.id}>{team.name}</option>)}
          </select></label>}
        </div>
      </header>
      {error && <p className="form-alert" role="alert">{error}</p>}

      <div className="support-dashboard__layout">
        {!internal && !selected && (
          <form className="support-panel support-ticket-form" onSubmit={createTicket}>
            <h2>Open a support ticket</h2>
            <label>Category
              <select value={category} onChange={(event) => setCategory(event.target.value)}>
                {categories.map((item) => <option key={item} value={item}>{label(item)}</option>)}
              </select>
            </label>
            <label>Priority
              <select value={priority} onChange={(event) => setPriority(event.target.value as Priority)}>
                {priorities.map((item) => <option key={item} value={item}>{label(item)}</option>)}
              </select>
            </label>
            <label>Subject<input value={subject} onChange={(event) => setSubject(event.target.value)} required minLength={3} maxLength={180} /></label>
            <label>Description<textarea value={body} onChange={(event) => setBody(event.target.value)} required minLength={1} maxLength={20000} /></label>
            <label>Attachments (up to 3 files, 500 KiB each)
              <input type="file" accept=".pdf,.png,.jpg,.jpeg,.txt,application/pdf,image/png,image/jpeg,text/plain" multiple onChange={(event) => setTicketFiles(Array.from(event.target.files ?? []))} />
            </label>
            {ticketFiles.map((file) => <small key={`${file.name}-${file.size}`}>{file.name} · {Math.ceil(file.size / 1024)} KiB</small>)}
            <button className="button button--primary" disabled={busy || !selectedOrganizationId}>Create ticket</button>
          </form>
        )}

        <section className="support-panel support-ticket-list" aria-label="Ticket list">
          <h2>{internal ? "All tickets" : "Your organization's tickets"}</h2>
          {ticketsLoading
            ? <p className="support-dashboard__empty" role="status">Loading tickets…</p>
            : tickets.length === 0
              ? <p className="support-dashboard__empty">No persisted tickets match this view.</p>
            : tickets.map((ticket) => (
              <button className="support-ticket-list__item" type="button" key={ticket.id} onClick={() => void openTicket(ticket)}>
                <span><strong>{ticket.ticketNumber}</strong><span>{ticket.subject}</span></span>
                <span className="support-ticket-list__meta">
                  {label(ticket.status)} · {label(ticket.priority)}
                  {internal && <small>Age {elapsedLabel(ticket.createdAt)} · {
                    ticket.firstResponseAt
                      ? ticket.resolvedAt ? "Resolved" : "Resolution target"
                      : "First response target"
                  } {ticket.firstResponseAt && !ticket.resolvedAt
                    ? deadlineLabel(ticket.resolutionDueAt)
                    : deadlineLabel(ticket.firstResponseDueAt)}</small>}
                </span>
              </button>
            ))}
          <div className="support-pagination" aria-label="Ticket list pages">
            <button type="button" className="button button--small button--outline" disabled={!cursorStack.length} onClick={() => setCursorStack((current) => current.slice(0, -1))}>Previous</button>
            <button type="button" className="button button--small button--outline" disabled={!nextCursor} onClick={() => { if (nextCursor) setCursorStack((current) => [...current, nextCursor]); }}>Next</button>
          </div>
        </section>

        {selected && (
          <section className="support-panel support-ticket-detail" aria-label={`Ticket ${selected.ticket.ticketNumber}`}>
            <div className="support-ticket-detail__heading">
              <div><p>{selected.ticket.ticketNumber} · {label(selected.ticket.category)}</p><h2>{selected.ticket.subject}</h2></div>
              <button className="button button--small button--outline" type="button" onClick={() => setSelected(null)}>Back to list</button>
            </div>
            {internal && (
              <div className="support-ticket-controls">
                <label>Status<select value={selected.ticket.status} onChange={(event) => void updateTicket("status", event.target.value)}>
                  {statuses.map((item) => <option key={item} value={item}>{label(item)}</option>)}
                </select></label>
                <label>Priority<select value={selected.ticket.priority} onChange={(event) => void updateTicket("priority", event.target.value)}>
                  {priorities.map((item) => <option key={item} value={item}>{label(item)}</option>)}
                </select></label>
                <form onSubmit={assign}>
                  <label>Agent<select name="assignedToId" defaultValue={selected.ticket.assignedToId ?? ""}>
                    <option value="">Unassigned</option>
                    {agents.map((agent) => <option key={agent.userId} value={agent.userId}>{agent.user.email} ({label(agent.role)})</option>)}
                  </select></label>
                  <label>Team<select name="teamId" defaultValue={selected.ticket.teamId ?? ""}>
                    <option value="">No team</option>
                    {teams.filter((team) => team.organizationId === selected.ticket.organizationId).map((team) => <option key={team.id} value={team.id}>{team.name}</option>)}
                  </select></label>
                  <button className="button button--small button--outline">Save assignment</button>
                </form>
                <button className="button button--small button--outline" type="button" onClick={() => void escalate()}>Escalate</button>
              </div>
            )}
            <div className="support-ticket-messages">
              {selected.ticket.messages.map((message) => (
                <article className={message.isInternal ? "support-message support-message--private" : "support-message"} key={message.id}>
                  <p>{message.isInternal ? "PRIVATE INTERNAL NOTE" : `Message · ${new Date(message.createdAt).toLocaleString()}`}</p>
                  <div>{message.body}</div>
                  {message.attachments.map((file) => (
                    <button
                      className="support-attachment"
                      type="button"
                      key={file.id}
                      disabled={file.scanStatus !== "CLEAN"}
                      aria-label={`${file.filename}, ${file.scanStatus === "CLEAN" ? "malware scan clean, download available" : `quarantined, scan ${label(file.scanStatus)}`}`}
                      onClick={() => void downloadAttachment(file.id, file.filename)}
                    >
                      {file.filename} · {Math.ceil(file.sizeBytes / 1024)} KiB · {
                        file.scanStatus === "CLEAN"
                          ? "Scan clean · download"
                          : file.scanStatus === "INFECTED" || file.scanStatus === "ERROR"
                            ? "Quarantined · unavailable"
                            : "Quarantined · scan pending"
                      }
                    </button>
                  ))}
                </article>
              ))}
            </div>
            {internal && <form onSubmit={(event) => { event.preventDefault(); void submitMessage(note, true); }}>
              <label>Private internal note<textarea value={note} onChange={(event) => setNote(event.target.value)} required maxLength={20000} /></label>
              <button className="button button--small button--outline" disabled={busy}>Add private note</button>
            </form>}
            <form onSubmit={(event) => { event.preventDefault(); void submitMessage(reply, false); }}>
              <label>{internal ? "Reply to customer" : "Reply"}<textarea value={reply} onChange={(event) => setReply(event.target.value)} required maxLength={20000} /></label>
              <label>Attachments (up to 3 files, 500 KiB each)
                <input type="file" accept=".pdf,.png,.jpg,.jpeg,.txt,application/pdf,image/png,image/jpeg,text/plain" multiple onChange={(event) => setReplyFiles(Array.from(event.target.files ?? []))} />
              </label>
              {replyFiles.map((file) => <small key={`${file.name}-${file.size}`}>{file.name} · {Math.ceil(file.size / 1024)} KiB</small>)}
              <button className="button button--primary" disabled={busy}>Send reply</button>
            </form>
            {internal && selected.ticket.slaEvents && (
              <div className="support-sla-history">
                <h3>SLA and activity history</h3>
                <p>First response due: {selected.ticket.firstResponseDueAt ? new Date(selected.ticket.firstResponseDueAt).toLocaleString() : "Not set"} ({deadlineLabel(selected.ticket.firstResponseDueAt)})</p>
                <p>Resolution due: {selected.ticket.resolutionDueAt ? new Date(selected.ticket.resolutionDueAt).toLocaleString() : "Not set"} ({deadlineLabel(selected.ticket.resolutionDueAt)})</p>
                {selected.ticket.slaEvents.map((event, index) => <p key={`${event.type}-${event.recordedAt}-${index}`}>{label(event.type)} · {new Date(event.recordedAt).toLocaleString()}</p>)}
                {selected.ticket.auditEvents?.map((event, index) => <p key={`${event.action}-${event.createdAt}-${index}`}>{label(event.action)} · {new Date(event.createdAt).toLocaleString()}</p>)}
              </div>
            )}
          </section>
        )}
      </div>
      {internal && <SupportAdminControls />}
    </section>
  );
}
