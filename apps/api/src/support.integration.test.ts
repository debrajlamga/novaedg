import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import type { OutgoingHttpHeader } from "node:http";
import { createAppServer } from "./app.js";
import { readConfig } from "./config.js";
import { createPrismaClient } from "./database.js";
import { generateEmailDkimKey } from "./email-dkim.js";
import { decryptEmailPayload, SYSTEM_MAIL_ORGANIZATION_ID } from "./email-content.js";
import { SupportAgentRole } from "./generated/prisma/client.js";
import { executeQueueJob } from "./job-queue-worker.js";
import { getTestDatabaseUrl, verifyTestDatabaseIdentity } from "./test-database-safety.js";

function sessionCookie(value: OutgoingHttpHeader | undefined): string {
  const cookies = Array.isArray(value)
    ? value.filter((cookie): cookie is string => typeof cookie === "string")
    : typeof value === "string"
      ? [value]
      : [];
  return cookies.map((cookie) => cookie.split(";", 1)[0]).join("; ");
}

test("M19 support tickets enforce tenant/staff access and persist conversations, attachments and SLA work", async () => {
  const databaseUrl = getTestDatabaseUrl();
  const prisma = createPrismaClient(databaseUrl);
  const runId = randomUUID();
  const suffix = runId.slice(0, 8);
  const organizationId = randomUUID();
  const otherOrganizationId = randomUUID();
  const organizationSlug = `m19-support-${suffix}`;
  const otherOrganizationSlug = `m19-support-other-${suffix}`;
  const customerEmail = `m19-customer-${suffix}@example.test`;
  const outsiderEmail = `m19-outsider-${suffix}@example.test`;
  const agentEmail = `m19-agent-${suffix}@example.test`;
  const invitedStaffEmail = `m191-invited-${suffix}@example.test`;
  const revokedStaffEmail = `m191-revoked-${suffix}@example.test`;
  const expiredStaffEmail = `m191-expired-${suffix}@example.test`;
  const password = "M19-support-integration-password-123";
  const systemDomainName = `m19-${suffix}.system.example.test`;
  const config = readConfig({
    NODE_ENV: "test",
    DEPLOYMENT_ENVIRONMENT: "test",
    DATABASE_URL: databaseUrl,
    JWT_SECRET: "m19-test-jwt-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: "http://localhost:3000",
    WEB_URL: "https://console.example.test",
    CERTIFICATE_MASTER_KEY: "42".repeat(32),
    CERTIFICATE_KEYRING_JSON: "",
    EMAIL_ENCRYPTION_KEYRING_JSON: JSON.stringify({ 1: "31".repeat(32) }),
    EMAIL_ACTIVE_KEY_VERSION: "1",
    EMAIL_FROM_ADDRESS: `noreply@${systemDomainName}`,
    EMAIL_VERIFICATION_REQUIRED: "false",
    CLAMAV_HOST: "127.0.0.1",
    CLAMAV_PORT: "3310",
  });
  const app = createAppServer(config, prisma);
  let customerId: string | undefined;
  let outsiderId: string | undefined;
  let agentId: string | undefined;
  let systemDomainId: string | undefined;
  let invitedStaffId: string | undefined;
  let organizationCreated = false;
  let otherOrganizationCreated = false;
  let registrationAddress = 1;

  try {
    await prisma.$connect();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await app.ready();

    const systemDkim = generateEmailDkimKey(config);
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const systemDomain = await prisma.emailSenderDomain.create({
      data: {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        domain: systemDomainName,
        verificationTokenHash: randomUUID().replaceAll("-", "").padEnd(64, "0"),
        verifiedAt: new Date(),
      },
    });
    systemDomainId = systemDomain.id;
    await prisma.emailDkimKey.create({
      data: {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        senderDomainId: systemDomain.id,
        selector: systemDkim.selector,
        publicKey: systemDkim.publicKey,
        privateKeyCiphertext: Uint8Array.from(systemDkim.encrypted.privateKeyCiphertext),
        privateKeyIv: Uint8Array.from(systemDkim.encrypted.privateKeyIv),
        privateKeyTag: Uint8Array.from(systemDkim.encrypted.privateKeyTag),
        encryptionKeyVersion: systemDkim.encrypted.encryptionKeyVersion,
        activatedAt: new Date(),
      },
    });

    async function register(email: string) {
      await verifyTestDatabaseIdentity(prisma, databaseUrl);
      const response = await app.inject({
        method: "POST",
        url: "/api/v1/auth/register",
        remoteAddress: `10.19.0.${registrationAddress++}`,
        payload: { email, password },
      });
      assert.equal(response.statusCode, 201, response.body);
      const body = response.json<{ user: { id: string } }>();
      return { userId: body.user.id, cookie: sessionCookie(response.headers["set-cookie"]) };
    }

    const customer = await register(customerEmail);
    customerId = customer.userId;
    const outsider = await register(outsiderEmail);
    outsiderId = outsider.userId;
    const agent = await register(agentEmail);
    agentId = agent.userId;

    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.organization.create({
      data: { id: organizationId, name: "M19 support test", slug: organizationSlug },
    });
    organizationCreated = true;
    await prisma.organization.create({
      data: { id: otherOrganizationId, name: "M19 support isolation", slug: otherOrganizationSlug },
    });
    otherOrganizationCreated = true;
    await prisma.organizationMember.createMany({
      data: [
        { organizationId, userId: customer.userId, role: "OWNER" },
        { organizationId: otherOrganizationId, userId: outsider.userId, role: "OWNER" },
      ],
    });
    await prisma.supportAgent.create({
      data: { userId: agent.userId, role: SupportAgentRole.ADMIN },
    });

    const teamResponse = await app.inject({
      method: "POST",
      url: `/api/v1/support/internal/organizations/${organizationId}/teams`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { name: "M19 Support Team" },
    });
    assert.equal(teamResponse.statusCode, 201, teamResponse.body);
    const teamId = teamResponse.json<{ team: { id: string } }>().team.id;
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.supportTeam.update({
      where: { id: teamId },
      data: { agents: { connect: { userId: agent.userId } } },
    });

    const pdf = Buffer.from("%PDF-1.7\nM19 fixture\n");
    const createPayload = {
      category: "TECHNICAL",
      priority: "NORMAL",
      subject: "M19 persisted support request",
      body: "Ticket body <script>alert(1)</script> is stored as text.",
      idempotencyKey: `m19:${runId}:create`,
      attachments: [{
        filename: "../../support\r\nX-Injected: yes.pdf",
        mediaType: "application/pdf",
        contentBase64: pdf.toString("base64"),
      }],
    };
    const created = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/support/tickets`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      payload: createPayload,
    });
    assert.equal(created.statusCode, 201, created.body);
    assert.equal(created.json<{ notificationQueued: boolean }>().notificationQueued, true);
    const ticketId = created.json<{ ticket: { id: string; ticketNumber: string } }>().ticket.id;
    const ticketNumber = created.json<{ ticket: { ticketNumber: string } }>().ticket.ticketNumber;
    assert.match(ticketNumber, /^NE-\d{6}-[A-F0-9]{8}$/);

    const duplicateCreate = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/support/tickets`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      payload: createPayload,
    });
    assert.equal(duplicateCreate.statusCode, 200, duplicateCreate.body);
    assert.equal(duplicateCreate.json<{ duplicate: boolean }>().duplicate, true);
    const conflictingCreate = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/support/tickets`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      payload: { ...createPayload, subject: "Different ticket subject" },
    });
    assert.equal(conflictingCreate.statusCode, 409);

    const slaJobs = await prisma.persistentJob.count({
      where: { organizationId, jobType: "SUPPORT_SLA_CHECK", status: "QUEUED" },
    });
    assert.equal(slaJobs, 4);
    const storedAttachment = await prisma.supportAttachment.findFirstOrThrow({
      where: { message: { ticketId } },
    });
    assert.notDeepEqual(Buffer.from(storedAttachment.encryptedContent), pdf);
    assert.equal(storedAttachment.filename, "support__X-Injected_ yes.pdf");
    assert.equal(storedAttachment.scanStatus, "PENDING");
    const scanJob = await prisma.persistentJob.findFirstOrThrow({
      where: {
        organizationId,
        jobType: "SUPPORT_ATTACHMENT_SCAN",
        payload: { path: ["attachmentId"], equals: storedAttachment.id },
      },
    });
    const quarantined = await app.inject({
      method: "GET",
      url: `/api/v1/support/attachments/${storedAttachment.id}`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
    });
    assert.equal(quarantined.statusCode, 423, quarantined.body);
    await executeQueueJob(app, {
      id: scanJob.id,
      organizationId,
      jobType: "SUPPORT_ATTACHMENT_SCAN",
      schemaVersion: scanJob.schemaVersion,
      payload: scanJob.payload,
      attemptCount: 1,
      maxAttempts: scanJob.maxAttempts,
      startedAt: new Date(),
      leaseOwner: "m191-support-integration",
      leaseToken: randomUUID(),
      attemptId: randomUUID(),
    });
    const cleanAttachment = await prisma.supportAttachment.findUniqueOrThrow({
      where: { id: storedAttachment.id },
      select: { scanStatus: true, scannedAt: true, scannerResult: true },
    });
    assert.equal(cleanAttachment.scanStatus, "CLEAN");
    assert.ok(cleanAttachment.scannedAt);
    assert.equal(cleanAttachment.scannerResult, "OK");

    const customerDetail = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/support/tickets/${ticketId}`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
    });
    assert.equal(customerDetail.statusCode, 200, customerDetail.body);
    const attachmentId = customerDetail.json<{ ticket: { messages: { attachments: { id: string }[] }[] } }>()
      .ticket.messages[0]?.attachments[0]?.id;
    assert.ok(attachmentId);
    const attachmentDownload = await app.inject({
      method: "GET",
      url: `/api/v1/support/attachments/${attachmentId}`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
    });
    assert.equal(attachmentDownload.statusCode, 200);
    assert.deepEqual(attachmentDownload.rawPayload, pdf);
    const unauthorizedDownload = await app.inject({
      method: "GET",
      url: `/api/v1/support/attachments/${attachmentId}`,
      headers: { origin: "http://localhost:3000", cookie: outsider.cookie },
    });
    assert.equal(unauthorizedDownload.statusCode, 404);

    const crossTenantRead = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${otherOrganizationId}/support/tickets/${ticketId}`,
      headers: { origin: "http://localhost:3000", cookie: outsider.cookie },
    });
    assert.equal(crossTenantRead.statusCode, 404);
    const customerStaffList = await app.inject({
      method: "GET",
      url: "/api/v1/support/internal/tickets",
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
    });
    assert.equal(customerStaffList.statusCode, 403);

    const assignment = await app.inject({
      method: "PATCH",
      url: `/api/v1/support/internal/tickets/${ticketId}/assignment`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { assignedToId: agent.userId, teamId },
    });
    assert.equal(assignment.statusCode, 200, assignment.body);
    const note = await app.inject({
      method: "POST",
      url: `/api/v1/support/internal/tickets/${ticketId}/notes`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { body: "Private agent-only note", idempotencyKey: `m19:${runId}:note` },
    });
    assert.equal(note.statusCode, 201, note.body);

    const customerViewAfterNote = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/support/tickets/${ticketId}`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
    });
    assert.equal(customerViewAfterNote.statusCode, 200);
    assert.equal(customerViewAfterNote.body.includes("Private agent-only note"), false);
    const internalView = await app.inject({
      method: "GET",
      url: `/api/v1/support/internal/tickets/${ticketId}`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
    });
    assert.equal(internalView.statusCode, 200, internalView.body);
    assert.equal(internalView.body.includes("Private agent-only note"), true);

    const eicar = Buffer.from("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    const customerReplyPayload = {
      body: "Customer follow-up",
      idempotencyKey: `m19:${runId}:reply`,
      attachments: [{
        filename: "virus-fixture.txt",
        mediaType: "text/plain",
        contentBase64: eicar.toString("base64"),
      }],
    };
    const reply = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/support/tickets/${ticketId}/replies`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      payload: customerReplyPayload,
    });
    assert.equal(reply.statusCode, 201, reply.body);
    assert.equal(reply.json<{ notificationQueued: boolean }>().notificationQueued, true);
    const infectedAttachment = await prisma.supportAttachment.findFirstOrThrow({
      where: { message: { id: reply.json<{ messageId: string }>().messageId } },
    });
    assert.equal(infectedAttachment.scanStatus, "PENDING");
    const infectedJob = await prisma.persistentJob.findFirstOrThrow({
      where: {
        organizationId,
        jobType: "SUPPORT_ATTACHMENT_SCAN",
        payload: { path: ["attachmentId"], equals: infectedAttachment.id },
      },
    });
    await executeQueueJob(app, {
      id: infectedJob.id,
      organizationId,
      jobType: "SUPPORT_ATTACHMENT_SCAN",
      schemaVersion: infectedJob.schemaVersion,
      payload: infectedJob.payload,
      attemptCount: 1,
      maxAttempts: infectedJob.maxAttempts,
      startedAt: new Date(),
      leaseOwner: "m191-support-integration",
      leaseToken: randomUUID(),
      attemptId: randomUUID(),
    });
    const infectedStatus = await prisma.supportAttachment.findUniqueOrThrow({
      where: { id: infectedAttachment.id },
      select: { scanStatus: true, scannerResult: true, scannedAt: true },
    });
    assert.equal(infectedStatus.scanStatus, "INFECTED");
    assert.equal(infectedStatus.scannerResult, "Eicar-Test-Signature");
    assert.ok(infectedStatus.scannedAt);
    const infectedDownload = await app.inject({
      method: "GET",
      url: `/api/v1/support/attachments/${infectedAttachment.id}`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
    });
    assert.equal(infectedDownload.statusCode, 423);
    const duplicateReply = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/support/tickets/${ticketId}/replies`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      payload: customerReplyPayload,
    });
    assert.equal(duplicateReply.statusCode, 200);
    const conflictingReply = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/support/tickets/${ticketId}/replies`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      payload: { ...customerReplyPayload, body: "Conflicting reply" },
    });
    assert.equal(conflictingReply.statusCode, 409);

    const policy = await app.inject({
      method: "PUT",
      url: `/api/v1/support/internal/organizations/${organizationId}/sla-policies`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: {
        priority: "HIGH",
        firstResponseMinutes: 45,
        resolutionMinutes: 900,
        businessHours: {
          mode: "BUSINESS_HOURS",
          timeZone: "America/Los_Angeles",
          workingDays: [1, 2, 3, 4, 5],
          startTime: "09:00",
          endTime: "17:00",
          holidays: ["2026-12-25"],
        },
      },
    });
    assert.equal(policy.statusCode, 200, policy.body);
    const priority = await app.inject({
      method: "PATCH",
      url: `/api/v1/support/internal/tickets/${ticketId}/priority`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { priority: "HIGH" },
    });
    assert.equal(priority.statusCode, 200, priority.body);

    const priorityUpdatedTicket = await prisma.supportTicket.findUniqueOrThrow({
      where: { id: ticketId },
      select: { firstResponseDueAt: true },
    });
    assert.ok(priorityUpdatedTicket.firstResponseDueAt);
    async function runSlaJob(warning: boolean) {
      const job = await prisma.persistentJob.findFirstOrThrow({
        where: {
          organizationId,
          jobType: "SUPPORT_SLA_CHECK",
          AND: [
            { payload: { path: ["ticketId"], equals: ticketId } },
            { payload: { path: ["slaType"], equals: "FIRST_RESPONSE" } },
            { payload: { path: ["warning"], equals: warning } },
            { payload: { path: ["dueAt"], equals: priorityUpdatedTicket.firstResponseDueAt!.toISOString() } },
          ],
        },
      });
      return executeQueueJob(app, {
        id: job.id,
        organizationId,
        jobType: "SUPPORT_SLA_CHECK",
        schemaVersion: job.schemaVersion,
        payload: job.payload,
        attemptCount: 1,
        maxAttempts: job.maxAttempts,
        startedAt: new Date(),
        leaseOwner: "m191-support-integration",
        leaseToken: randomUUID(),
        attemptId: randomUUID(),
      });
    }
    await runSlaJob(true);
    await runSlaJob(true);
    await runSlaJob(false);
    assert.equal(await prisma.supportSlaEvent.count({
      where: { ticketId, type: "WARNING", dueAt: priorityUpdatedTicket.firstResponseDueAt },
    }), 1);
    assert.equal(await prisma.supportSlaEvent.count({
      where: { ticketId, type: "BREACH", dueAt: priorityUpdatedTicket.firstResponseDueAt },
    }), 1);

    const escalation = await app.inject({
      method: "POST",
      url: `/api/v1/support/internal/tickets/${ticketId}/escalations`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { reason: "Requires senior review" },
    });
    assert.equal(escalation.statusCode, 200, escalation.body);
    const status = await app.inject({
      method: "PATCH",
      url: `/api/v1/support/internal/tickets/${ticketId}/status`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { status: "WAITING_FOR_CUSTOMER" },
    });
    assert.equal(status.statusCode, 200, status.body);
    const resumedReply = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/support/tickets/${ticketId}/replies`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      payload: { body: "Following up after the support pause.", idempotencyKey: `m19:${runId}:resumed-reply` },
    });
    assert.equal(resumedReply.statusCode, 201, resumedReply.body);
    const resumedTicket = await prisma.supportTicket.findUniqueOrThrow({
      where: { id: ticketId },
      select: { status: true, slaPausedAt: true },
    });
    assert.equal(resumedTicket.status, "WAITING_FOR_SUPPORT");
    assert.equal(resumedTicket.slaPausedAt, null);
    assert.ok(await prisma.supportSlaDeadlineHistory.findFirst({
      where: { ticketId, reason: "SLA_RESUMED" },
    }));

    const resolveTicket = await app.inject({
      method: "PATCH",
      url: `/api/v1/support/internal/tickets/${ticketId}/status`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { status: "RESOLVED" },
    });
    assert.equal(resolveTicket.statusCode, 200, resolveTicket.body);
    const reopenTicket = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/support/tickets/${ticketId}/replies`,
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      payload: { body: "Reopening this recently resolved issue.", idempotencyKey: `m19:${runId}:reopen-reply` },
    });
    assert.equal(reopenTicket.statusCode, 201, reopenTicket.body);
    const reopenedTicket = await prisma.supportTicket.findUniqueOrThrow({
      where: { id: ticketId },
      select: { status: true, resolvedAt: true },
    });
    assert.equal(reopenedTicket.status, "OPEN");
    assert.equal(reopenedTicket.resolvedAt, null);
    assert.ok(await prisma.supportSlaDeadlineHistory.findFirst({
      where: { ticketId, reason: "TICKET_REOPENED" },
    }));

    const ticketRecord = await prisma.supportTicket.findUniqueOrThrow({
      where: { id: ticketId },
      include: {
        assignments: true,
        messages: true,
        slaEvents: true,
        slaDeadlineHistory: true,
        auditEvents: true,
      },
    });
    assert.equal(ticketRecord.ticketNumber, ticketNumber);
    assert.equal(ticketRecord.assignedToId, agent.userId);
    assert.equal(ticketRecord.teamId, teamId);
    assert.ok(ticketRecord.slaEvents.some((event) => event.type === "ESCALATION"));
    assert.deepEqual(ticketRecord.slaCalendar, {
      mode: "BUSINESS_HOURS",
      timeZone: "America/Los_Angeles",
      workingDays: [1, 2, 3, 4, 5],
      startTime: "09:00",
      endTime: "17:00",
      holidays: ["2026-12-25"],
    });
    assert.ok(ticketRecord.slaDeadlineHistory.some((event) => event.reason === "PRIORITY_CHANGED"));
    assert.ok(ticketRecord.auditEvents.some((event) => event.action === "ticket.internal_note_added"));
    assert.ok(ticketRecord.messages.some((message) => message.isInternal));
    assert.ok(ticketRecord.assignments.length >= 1);

    const queuedNotifications = await prisma.emailMessage.count({
      where: { organizationId: SYSTEM_MAIL_ORGANIZATION_ID, createdById: customer.userId },
    });
    assert.ok(queuedNotifications >= 2);

    const unauthorizedInvitation = await app.inject({
      method: "POST",
      url: "/api/v1/support/internal/staff/invitations",
      headers: { origin: "http://localhost:3000", cookie: customer.cookie },
      remoteAddress: "10.19.1.1",
      payload: { email: invitedStaffEmail, role: "AGENT" },
    });
    assert.equal(unauthorizedInvitation.statusCode, 403);

    async function invitationToken(recipient: string): Promise<{ id: string; token: string }> {
      const invitations = await prisma.supportStaffInvitation.findMany({
        where: { email: recipient, createdById: agent.userId },
        orderBy: { createdAt: "desc" },
        take: 1,
        select: { id: true },
      });
      assert.ok(invitations[0], `Invitation for ${recipient} was persisted`);
      const messages = await prisma.emailMessage.findMany({
        where: { organizationId: SYSTEM_MAIL_ORGANIZATION_ID, createdById: agent.userId },
        orderBy: { createdAt: "desc" },
        take: 100,
      });
      for (const message of messages) {
        const payload = decryptEmailPayload(config, message);
        if (payload.templateId !== "support_staff_invitation" || payload.recipients[0] !== recipient) continue;
        const link = /https:\/\/console\.example\.test\/support\/activate\?token=([A-Za-z0-9_-]{43})/
          .exec([payload.text, payload.html].filter(Boolean).join("\n"));
        assert.ok(link?.[1], "Invitation email contains its single-use activation token");
        return { id: invitations[0].id, token: link[1] };
      }
      assert.fail(`Persisted invitation email was not found for ${recipient}`);
    }

    let invitationRequestAddress = 2;
    const createInvitation = async (email: string) => {
      await verifyTestDatabaseIdentity(prisma, databaseUrl);
      const response = await app.inject({
        method: "POST",
        url: "/api/v1/support/internal/staff/invitations",
        headers: { origin: "http://localhost:3000", cookie: agent.cookie },
        remoteAddress: `10.19.1.${invitationRequestAddress++}`,
        payload: { email, role: "AGENT" },
      });
      assert.equal(response.statusCode, 201, response.body);
      return invitationToken(email);
    };

    const invited = await createInvitation(invitedStaffEmail);
    const alteredToken = `${invited.token[0] === "A" ? "B" : "A"}${invited.token.slice(1)}`;
    const invalidToken = await app.inject({
      method: "POST",
      url: "/api/v1/support/staff/invitations/accept",
      remoteAddress: "10.19.1.10",
      payload: { token: alteredToken, password },
    });
    assert.equal(invalidToken.statusCode, 400);
    const activation = await app.inject({
      method: "POST",
      url: "/api/v1/support/staff/invitations/accept",
      remoteAddress: "10.19.1.11",
      payload: { token: invited.token, password },
    });
    assert.equal(activation.statusCode, 201, activation.body);
    assert.equal(activation.json<{ activated: boolean; role: string }>().role, "AGENT");
    const reusedToken = await app.inject({
      method: "POST",
      url: "/api/v1/support/staff/invitations/accept",
      remoteAddress: "10.19.1.12",
      payload: { token: invited.token, password },
    });
    assert.equal(reusedToken.statusCode, 400);
    const invitedUser = await prisma.user.findFirstOrThrow({
      where: { email: invitedStaffEmail },
      select: { id: true, emailVerifiedAt: true, supportAgent: { select: { role: true, active: true } } },
    });
    invitedStaffId = invitedUser.id;
    assert.ok(invitedUser.emailVerifiedAt);
    assert.deepEqual(invitedUser.supportAgent, { role: SupportAgentRole.AGENT, active: true });

    const staffRoleChange = await app.inject({
      method: "PATCH",
      url: `/api/v1/support/internal/staff/${invitedUser.id}`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { role: "SENIOR" },
    });
    assert.equal(staffRoleChange.statusCode, 200, staffRoleChange.body);
    const staffDisable = await app.inject({
      method: "PATCH",
      url: `/api/v1/support/internal/staff/${invitedUser.id}`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { active: false },
    });
    assert.equal(staffDisable.statusCode, 200, staffDisable.body);
    const invitedLogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      remoteAddress: "10.19.0.90",
      payload: { email: invitedStaffEmail, password },
    });
    assert.equal(invitedLogin.statusCode, 200, invitedLogin.body);
    const disabledStaffAccess = await app.inject({
      method: "GET",
      url: "/api/v1/support/internal/teams",
      headers: { origin: "http://localhost:3000", cookie: sessionCookie(invitedLogin.headers["set-cookie"]) },
    });
    assert.equal(disabledStaffAccess.statusCode, 403);
    const staffReactivate = await app.inject({
      method: "PATCH",
      url: `/api/v1/support/internal/staff/${invitedUser.id}`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
      payload: { active: true },
    });
    assert.equal(staffReactivate.statusCode, 200, staffReactivate.body);
    const staffAudit = await prisma.auditLog.count({
      where: {
        actorId: agent.userId,
        resourceId: invitedUser.id,
        action: "support.staff.updated",
      },
    });
    assert.ok(staffAudit >= 3);

    const revoked = await createInvitation(revokedStaffEmail);
    const revokeInvitation = await app.inject({
      method: "DELETE",
      url: `/api/v1/support/internal/staff/invitations/${revoked.id}`,
      headers: { origin: "http://localhost:3000", cookie: agent.cookie },
    });
    assert.equal(revokeInvitation.statusCode, 204);
    const revokedActivation = await app.inject({
      method: "POST",
      url: "/api/v1/support/staff/invitations/accept",
      remoteAddress: "10.19.1.13",
      payload: { token: revoked.token, password },
    });
    assert.equal(revokedActivation.statusCode, 400);

    const expired = await createInvitation(expiredStaffEmail);
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.supportStaffInvitation.update({
      where: { id: expired.id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expiredActivation = await app.inject({
      method: "POST",
      url: "/api/v1/support/staff/invitations/accept",
      remoteAddress: "10.19.1.14",
      payload: { token: expired.token, password },
    });
    assert.equal(expiredActivation.statusCode, 400);
  } finally {
    await app.close();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const userIds = [customerId, outsiderId, agentId, invitedStaffId].filter((id): id is string => Boolean(id));
    if (userIds.length) {
      await prisma.persistentJob.deleteMany({
        where: {
          createdById: { in: userIds },
          jobType: { in: ["MAIL_DELIVERY", "SUPPORT_SLA_CHECK", "SUPPORT_ATTACHMENT_SCAN"] },
        },
      });
    }
    if (userIds.length || systemDomainId) {
      const messages = await prisma.emailMessage.findMany({
        where: {
          organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
          OR: [
            ...(userIds.length ? [{ createdById: { in: userIds } }] : []),
            ...(systemDomainId ? [{ senderDomainId: systemDomainId }] : []),
          ],
        },
        select: { id: true },
      });
      if (messages.length) {
        const messageIds = messages.map(({ id }) => id);
        await prisma.emailDeliveryAttempt.deleteMany({ where: { messageId: { in: messageIds } } });
        await prisma.emailMessage.deleteMany({ where: { id: { in: messageIds } } });
      }
    }
    if (organizationCreated) await prisma.organization.deleteMany({ where: { id: organizationId } });
    if (otherOrganizationCreated) await prisma.organization.deleteMany({ where: { id: otherOrganizationId } });
    if (userIds.length) await prisma.user.deleteMany({ where: { id: { in: userIds } } });
    if (systemDomainId) await prisma.emailSenderDomain.deleteMany({ where: { id: systemDomainId } });
    await prisma.$disconnect();
  }
});
