import assert from "node:assert/strict";
import test from "node:test";
import {
  calculateSupportSlaDeadlines,
  sanitizeSupportFilename,
  validateSupportAttachment,
} from "./support-routes.js";

test("support SLA deadlines use priority defaults and an explicit policy override", () => {
  const createdAt = new Date("2026-12-08T12:00:00.000Z");
  const urgent = calculateSupportSlaDeadlines(createdAt, "URGENT");
  assert.equal(urgent.firstResponseDueAt.toISOString(), "2026-12-08T12:15:00.000Z");
  assert.equal(urgent.resolutionDueAt.toISOString(), "2026-12-08T16:00:00.000Z");

  const configured = calculateSupportSlaDeadlines(createdAt, "LOW", {
    firstResponseMinutes: 30,
    resolutionMinutes: 90,
  });
  assert.equal(configured.firstResponseDueAt.toISOString(), "2026-12-08T12:30:00.000Z");
  assert.equal(configured.resolutionDueAt.toISOString(), "2026-12-08T13:30:00.000Z");
});

test("support attachment validation enforces declared type, signatures and bounded size", () => {
  assert.equal(validateSupportAttachment("application/pdf", Buffer.from("%PDF-1.7")), true);
  assert.equal(validateSupportAttachment("image/png", Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])), true);
  assert.equal(validateSupportAttachment("image/png", Buffer.from("not a png")), false);
  assert.equal(validateSupportAttachment("application/pdf", Buffer.from("not a pdf")), false);
  assert.equal(validateSupportAttachment("application/octet-stream", Buffer.from("safe text")), false);
  assert.equal(validateSupportAttachment("text/plain", Buffer.from([0x61, 0x00, 0x62, 0x63])), false);
  assert.equal(validateSupportAttachment("text/plain", Buffer.alloc(512_001, 0x61)), false);
});

test("support attachment filenames cannot escape paths or inject headers", () => {
  assert.equal(sanitizeSupportFilename("../../report\r\nX-Injected: yes.pdf"), "report__X-Injected_ yes.pdf");
  assert.equal(sanitizeSupportFilename("///"), "attachment");
});
