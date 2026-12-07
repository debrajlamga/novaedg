import assert from "node:assert/strict";
import test from "node:test";
import { readConfig } from "./config.js";
import {
  decryptEmailPayload,
  encryptEmailPayload,
} from "./email-content.js";
import { emailDomain, normalizeEmailAddress, normalizeEmailDomain } from "./email-address.js";
import {
  EmailDnsError,
  evaluateSpfRecord,
  inspectEmailDns,
  isDmarcDomainAligned,
  resolveSafeMxTargets,
  type EmailDnsResolver,
} from "./email-dns.js";
import { renderEmailTemplate } from "./email-templates.js";

const databaseUrl = "postgresql://test:test@localhost:5432/novaedge_test";
const config = readConfig({
  DATABASE_URL: databaseUrl,
  JWT_SECRET: "test-only-secret-that-is-at-least-32-bytes",
  EMAIL_ENCRYPTION_KEYRING_JSON: JSON.stringify({
    1: "2f".repeat(32),
  }),
});

test("normalizes addresses and rejects header injection and malformed domains", () => {
  assert.equal(normalizeEmailAddress("User@Exämple.test"), "User@xn--exmple-cua.test");
  assert.equal(emailDomain("User@example.test"), "example.test");
  assert.equal(normalizeEmailDomain(" EXÄMPLE.test. "), "xn--exmple-cua.test");
  assert.throws(() => normalizeEmailAddress("a@example.test\r\nBcc: victim@example.test"));
  assert.throws(() => normalizeEmailAddress("a..b@example.test"));
  assert.throws(() => normalizeEmailDomain("-invalid.example"));
});

test("versioned transactional templates escape untrusted HTML and reject unsafe links", () => {
  const rendered = renderEmailTemplate("password_reset", {
    recipientName: "<img src=x onerror=alert(1)>",
    details: "<script>alert(1)</script>",
    actionUrl: "https://accounts.example.test/reset?token=abc",
  });
  assert.equal(rendered.templateVersion, 1);
  assert.ok(rendered.html.includes("&lt;img src=x onerror=alert(1)&gt;"));
  assert.ok(rendered.html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
  assert.ok(!rendered.html.includes("<script>"));
  assert.throws(() => renderEmailTemplate("password_reset", {
    actionUrl: "javascript:alert(1)",
  }), /email_action_url_invalid/);
  assert.throws(() => renderEmailTemplate("password_reset", {
    actionUrl: "http://accounts.example.test/reset",
  }), /email_action_url_invalid/);
});

test("email payload encryption protects message bodies and round-trips", () => {
  const encrypted = encryptEmailPayload(config, {
    from: "noreply@example.test",
    recipients: ["recipient@example.net"],
    subject: "Sensitive subject",
    text: "Sensitive body",
    html: null,
  });
  assert.equal(Buffer.from(encrypted.encryptedPayload).includes(Buffer.from("Sensitive body")), false);
  assert.deepEqual(decryptEmailPayload(config, {
    encryptedPayload: encrypted.encryptedPayload,
    payloadIv: encrypted.payloadIv,
    payloadTag: encrypted.payloadTag,
    encryptionKeyVersion: encrypted.encryptionKeyVersion,
  }), {
    from: "noreply@example.test",
    recipients: ["recipient@example.net"],
    subject: "Sensitive subject",
    text: "Sensitive body",
    html: null,
    templateId: null,
    templateVersion: null,
  });
});

function dnsResolver(overrides: Partial<EmailDnsResolver> = {}): EmailDnsResolver {
  return {
    resolveMx: async () => [{ exchange: "mx.example.test", priority: 10 }],
    resolve4: async () => ["93.184.216.34"],
    resolve6: async () => {
      const error = Object.assign(new Error("no AAAA"), { code: "ENODATA" });
      throw error;
    },
    resolveTxt: async () => [],
    ...overrides,
  };
}

test("resolves MX targets in preference order and blocks private destinations", async () => {
  const targets = await resolveSafeMxTargets("example.test", dnsResolver({
    resolveMx: async () => [
      { exchange: "backup.example.test", priority: 20 },
      { exchange: "primary.example.test", priority: 5 },
    ],
  }));
  assert.deepEqual(targets.map((target) => [target.exchange, target.priority]), [
    ["primary.example.test", 5],
    ["backup.example.test", 20],
  ]);
  await assert.rejects(
    resolveSafeMxTargets("example.test", dnsResolver({
      resolve4: async () => ["127.0.0.1"],
    })),
    (error: unknown) => error instanceof EmailDnsError &&
      error.code === "mx_targets_unsafe",
  );
  await assert.rejects(
    resolveSafeMxTargets("example.test", dnsResolver({
      resolveMx: async () => [{ exchange: ".", priority: 0 }],
    })),
    (error: unknown) => error instanceof EmailDnsError &&
      error.code === "recipient_domain_has_no_mail",
  );
});

test("validates SPF, DKIM and DMARC syntax and alignment without internet DNS", async () => {
  const diagnostics = await inspectEmailDns(
    "example.test",
    "m18-test",
    "YWJjZA==",
    dnsResolver({
      resolveTxt: async (host) => {
        if (host === "example.test") return [["v=spf1 ip4:93.184.216.34 -all"]];
        if (host === "m18-test._domainkey.example.test") {
          return [["v=DKIM1; k=rsa; p=YWJjZA=="]];
        }
        if (host === "_dmarc.example.test") return [["v=DMARC1; p=reject; adkim=s; aspf=s"]];
        return [];
      },
    }),
  );
  assert.deepEqual(diagnostics, {
    spf: "PASS",
    spfEvaluation: "NOT_EVALUATED",
    dkim: "PASS",
    dmarc: "PASS",
    spfRecords: 1,
    dmarcPolicy: "reject",
  });
  assert.equal(isDmarcDomainAligned("mail.example.co.uk", "example.co.uk", false), true);
  assert.equal(isDmarcDomainAligned("mail.example.co.uk", "example.co.uk", true), false);
  assert.equal(isDmarcDomainAligned("example.co.uk.attacker.test", "example.co.uk", false), false);
  const invalidRecords = await inspectEmailDns(
    "example.test",
    "m18-test",
    "YWJjZA==",
    dnsResolver({
      resolveTxt: async (host) => {
        if (host === "example.test") {
          return [["v=spf1 ip4:999.2.3.4 -all"]];
        }
        if (host === "m18-test._domainkey.example.test") {
          return [["v=DKIM1; k=rsa; p=YWJjZA=="]];
        }
        if (host === "_dmarc.example.test") {
          return [["v=DMARC1; p=reject"], ["v=DMARC1; p=none"]];
        }
        return [];
      },
    }),
  );
  assert.equal(invalidRecords.spf, "INVALID");
  assert.equal(invalidRecords.dmarc, "INVALID");
});

test("reports NXDOMAIN as missing DNS configuration rather than a resolver error", async () => {
  const notFound = Object.assign(new Error("not found"), { code: "ENOTFOUND" });
  const diagnostics = await inspectEmailDns(
    "missing.example.test",
    "m18-test",
    "YWJjZA==",
    dnsResolver({
      resolveTxt: async () => {
        throw notFound;
      },
    }),
  );
  assert.deepEqual(diagnostics, {
    spf: "MISSING",
    spfEvaluation: "NOT_EVALUATED",
    dkim: "MISSING",
    dmarc: "MISSING",
    spfRecords: 0,
    dmarcPolicy: null,
  });
});

test("evaluates bounded SPF mechanisms, includes and lookup limits", async () => {
  const basic = await evaluateSpfRecord(
    "example.test",
    "93.184.216.34",
    "mx.example.test",
    dnsResolver({
      resolveTxt: async (host) =>
        host === "example.test"
          ? [["v=spf1 ip4:93.184.216.0/24 -all"]]
          : [],
    }),
  );
  assert.equal(basic.status, "PASS");

  const include = await evaluateSpfRecord(
    "example.test",
    "203.0.113.10",
    "mx.example.test",
    dnsResolver({
      resolveTxt: async (host) =>
        host === "example.test"
          ? [["v=spf1 include:_spf.provider.test -all"]]
          : host === "_spf.provider.test"
            ? [["v=spf1 ip4:203.0.113.0/24 -all"]]
            : [],
    }),
  );
  assert.equal(include.status, "PASS");

  const tooMany = await evaluateSpfRecord(
    "example.test",
    "203.0.113.10",
    "mx.example.test",
    dnsResolver({
      resolveTxt: async (host) => {
        if (host === "example.test") {
          return [[`v=spf1 ${Array.from({ length: 11 }, (_, index) => `include:_spf${index}.provider.test`).join(" ")} -all`]];
        }
        return [["v=spf1 -all"]];
      },
    }),
  );
  assert.equal(tooMany.status, "PERMERROR");
  assert.equal(tooMany.dnsLookups, 10);

  const unsupportedPtr = await evaluateSpfRecord(
    "example.test",
    "203.0.113.10",
    "mx.example.test",
    dnsResolver({
      resolveTxt: async (host) =>
        host === "example.test" ? [["v=spf1 ptr -all"]] : [],
    }),
  );
  assert.equal(unsupportedPtr.status, "PERMERROR");
  assert.equal(unsupportedPtr.detail, "ptr_mechanism_not_evaluated");
});
