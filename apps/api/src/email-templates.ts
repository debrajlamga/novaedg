export const EMAIL_TEMPLATE_VERSION = 1;

export type EmailTemplateId =
  | "account_verification"
  | "email_otp"
  | "welcome"
  | "password_reset"
  | "security_notification"
  | "email_change_verification"
  | "domain_verification"
  | "tls_lifecycle"
  | "billing_notification"
  | "support_ticket_update"
  | "support_staff_invitation"
  | "organization_invitation"
  | "alert_notification";

export interface EmailTemplateValues {
  readonly recipientName?: string;
  readonly actionUrl?: string;
  readonly code?: string;
  readonly details?: string;
}

export interface RenderedEmailTemplate {
  readonly templateId: EmailTemplateId;
  readonly templateVersion: number;
  readonly subject: string;
  readonly text: string;
  readonly html: string;
}

const definitions: Record<EmailTemplateId, {
  subject: string;
  headline: string;
  message: string;
  action?: string;
}> = {
  account_verification: {
    subject: "Verify your NOVAEDGE account",
    headline: "Verify your email address",
    message: "Confirm this address to finish setting up your NOVAEDGE account.",
    action: "Verify email address",
  },
  email_otp: {
    subject: "Your NOVAEDGE sign-in code",
    headline: "Your sign-in code",
    message: "Use this one-time code to continue. It expires shortly and can only be used once.",
  },
  welcome: {
    subject: "Welcome to NOVAEDGE",
    headline: "Welcome to NOVAEDGE",
    message: "Your email address is verified. You can now securely use your NOVAEDGE account.",
    action: "Open NOVAEDGE",
  },
  password_reset: {
    subject: "Reset your NOVAEDGE password",
    headline: "Reset your password",
    message: "A password reset was requested for your account. The link expires shortly and can only be used once.",
    action: "Reset password",
  },
  security_notification: {
    subject: "NOVAEDGE account security notice",
    headline: "Account security notice",
    message: "A security-sensitive change was made to your NOVAEDGE account. If this was not you, secure your account.",
    action: "Review account security",
  },
  email_change_verification: {
    subject: "Verify your new NOVAEDGE email address",
    headline: "Confirm your new email address",
    message: "Confirm this address to complete the requested email change.",
    action: "Confirm email change",
  },
  domain_verification: {
    subject: "Verify your NOVAEDGE sender domain",
    headline: "Verify your sender domain",
    message: "Add the provided DNS record, then verify the domain in NOVAEDGE.",
  },
  tls_lifecycle: {
    subject: "NOVAEDGE TLS certificate update",
    headline: "TLS certificate update",
    message: "There is an update about a TLS certificate in your NOVAEDGE workspace.",
  },
  billing_notification: {
    subject: "NOVAEDGE billing notification",
    headline: "Billing notification",
    message: "There is an update about billing for your NOVAEDGE workspace.",
  },
  support_ticket_update: {
    subject: "NOVAEDGE support ticket update",
    headline: "Support ticket update",
    message: "There is an update to your NOVAEDGE support ticket.",
  },
  support_staff_invitation: {
    subject: "NOVAEDGE internal support invitation",
    headline: "Activate your NOVAEDGE support account",
    message: "An authorized NOVAEDGE administrator invited you to join the internal support team. Use this single-use link to set your password and activate access.",
    action: "Accept support invitation",
  },
  organization_invitation: {
    subject: "NOVAEDGE organization invitation",
    headline: "You have been invited to an organization",
    message: "An organization owner invited you to join a NOVAEDGE organization. Sign in with the invited, verified email address to review and accept this single-use invitation.",
    action: "Review organization invitation",
  },
  alert_notification: {
    subject: "NOVAEDGE alert notification",
    headline: "Alert notification",
    message: "A NOVAEDGE monitoring alert requires attention. Details are included below.",
  },
};

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;",
  })[character]!);
}

function safeActionUrl(value: string | undefined): string | null {
  if (!value) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("email_action_url_invalid");
  }
  const localHttp = url.protocol === "http:" &&
    ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if ((!localHttp && url.protocol !== "https:") || url.username || url.password) {
    throw new Error("email_action_url_invalid");
  }
  return url.toString();
}

export function renderEmailTemplate(
  templateId: EmailTemplateId,
  values: EmailTemplateValues = {},
): RenderedEmailTemplate {
  const definition = definitions[templateId];
  if (!definition) throw new Error("email_template_unknown");
  const actionUrl = safeActionUrl(values.actionUrl);
  const name = values.recipientName?.trim();
  const greeting = name ? `Hello ${name},` : "Hello,";
  const details = values.code
    ? `Your one-time code is ${values.code}.`
    : values.details?.trim() || "";
  const text = [
    "NOVAEDGE",
    "",
    definition.headline,
    "",
    greeting,
    definition.message,
    details,
    actionUrl && definition.action ? `${definition.action}: ${actionUrl}` : "",
    "",
    "If you did not request this, you can ignore this message.",
    "NOVAEDGE",
  ].filter(Boolean).join("\n");
  const html = [
    '<!doctype html><html lang="en"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<title>${escapeHtml(definition.subject)}</title></head>`,
    '<body style="margin:0;background:#f3f6fb;font-family:Arial,sans-serif;color:#142033">',
    '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:24px 12px">',
    '<tr><td align="center"><table role="presentation" width="600" cellspacing="0" cellpadding="0" style="max-width:600px;background:#fff;border-radius:12px;padding:32px">',
    '<tr><td><strong style="color:#1769aa;font-size:20px">NOVAEDGE</strong>',
    `<h1 style="font-size:24px;line-height:1.3">${escapeHtml(definition.headline)}</h1>`,
    `<p>${escapeHtml(greeting)}</p><p>${escapeHtml(definition.message)}</p>`,
    details ? `<p>${escapeHtml(details)}</p>` : "",
    actionUrl && definition.action
      ? `<p><a href="${escapeHtml(actionUrl)}" style="display:inline-block;background:#1769aa;color:#fff;padding:12px 18px;border-radius:6px;text-decoration:none">${escapeHtml(definition.action)}</a></p>`
      : "",
    '<p style="font-size:13px;color:#526174">If you did not request this, you can ignore this message.</p>',
    "</td></tr></table></td></tr></table></body></html>",
  ].join("");
  return {
    templateId,
    templateVersion: EMAIL_TEMPLATE_VERSION,
    subject: definition.subject,
    text,
    html,
  };
}
