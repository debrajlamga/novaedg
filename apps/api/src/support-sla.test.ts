import assert from "node:assert/strict";
import test from "node:test";
import {
  addBusinessMilliseconds,
  businessMillisecondsBetween,
  parseSupportBusinessCalendar,
} from "./support-sla.js";

const calendar = (holidays: string[] = []) => parseSupportBusinessCalendar({
  mode: "BUSINESS_HOURS",
  timeZone: "America/New_York",
  workingDays: [1, 2, 3, 4, 5],
  startTime: "09:00",
  endTime: "17:00",
  holidays,
});

test("business-calendar deadlines skip evenings, weekends, and configured holidays", () => {
  const deadline = addBusinessMilliseconds(
    new Date("2026-12-18T21:00:00.000Z"),
    120 * 60_000,
    calendar(["2026-12-21"]),
  );
  assert.equal(deadline.toISOString(), "2026-12-22T15:00:00.000Z");
});

test("out-of-hours starts roll to the next working opening", () => {
  const deadline = addBusinessMilliseconds(
    new Date("2026-12-21T22:00:00.000Z"),
    60 * 60_000,
    calendar(),
  );
  assert.equal(deadline.toISOString(), "2026-12-22T15:00:00.000Z");
});

test("business deadlines respect daylight-saving transitions", () => {
  const beforeSpringTransition = addBusinessMilliseconds(
    new Date("2026-03-09T13:00:00.000Z"),
    120 * 60_000,
    calendar(),
  );
  const afterFallTransition = addBusinessMilliseconds(
    new Date("2026-11-02T14:00:00.000Z"),
    120 * 60_000,
    calendar(),
  );
  assert.equal(beforeSpringTransition.toISOString(), "2026-03-09T15:00:00.000Z");
  assert.equal(afterFallTransition.toISOString(), "2026-11-02T16:00:00.000Z");
});

test("paused business time excludes nights and non-working days", () => {
  const elapsed = businessMillisecondsBetween(
    new Date("2026-12-18T21:00:00.000Z"),
    new Date("2026-12-21T15:00:00.000Z"),
    calendar(),
  );
  assert.equal(elapsed, 120 * 60_000);
});

test("business calendar rejects invalid zones and reversed hours", () => {
  assert.throws(() => parseSupportBusinessCalendar({
    mode: "BUSINESS_HOURS",
    timeZone: "Invalid/Zone",
    workingDays: [1],
    startTime: "09:00",
    endTime: "17:00",
    holidays: [],
  }));
  assert.throws(() => parseSupportBusinessCalendar({
    mode: "BUSINESS_HOURS",
    timeZone: "UTC",
    workingDays: [1],
    startTime: "17:00",
    endTime: "09:00",
    holidays: [],
  }));
});
