import { z } from "zod";

export const supportBusinessCalendarSchema = z.discriminatedUnion("mode", [
  z.object({ mode: z.literal("24x7") }).strict(),
  z.object({
    mode: z.literal("BUSINESS_HOURS"),
    timeZone: z.string().min(1).max(100),
    workingDays: z.array(z.number().int().min(1).max(7)).min(1).max(7),
    startTime: z.string().regex(/^(?:[01]\d|2[0-3]):[0-5]\d$/),
    endTime: z.string().regex(/^(?:[01]\d|2[0-3]):[0-5]\d$/),
    holidays: z.array(z.iso.date()).max(366),
  }).strict(),
]);

export type SupportBusinessCalendar = z.infer<typeof supportBusinessCalendarSchema>;

const partsFormatterCache = new Map<string, Intl.DateTimeFormat>();

function formatter(timeZone: string): Intl.DateTimeFormat {
  let value = partsFormatterCache.get(timeZone);
  if (!value) {
    value = new Intl.DateTimeFormat("en-CA", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    });
    partsFormatterCache.set(timeZone, value);
  }
  return value;
}

function localParts(timestamp: Date, timeZone: string): {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
} {
  const values = Object.fromEntries(
    formatter(timeZone).formatToParts(timestamp)
      .filter((part) => part.type !== "literal")
      .map((part) => [part.type, Number(part.value)]),
  );
  return {
    year: values.year!,
    month: values.month!,
    day: values.day!,
    hour: values.hour!,
    minute: values.minute!,
  };
}

function localDateKey(parts: { year: number; month: number; day: number }): string {
  return `${String(parts.year).padStart(4, "0")}-${String(parts.month).padStart(2, "0")}-${String(parts.day).padStart(2, "0")}`;
}

function dateKeyInZone(timestamp: Date, timeZone: string): string {
  return localDateKey(localParts(timestamp, timeZone));
}

function nextDateKey(dateKey: string): string {
  const [year, month, day] = dateKey.split("-").map(Number);
  const next = new Date(Date.UTC(year!, month! - 1, day! + 1));
  return `${String(next.getUTCFullYear()).padStart(4, "0")}-${String(next.getUTCMonth() + 1).padStart(2, "0")}-${String(next.getUTCDate()).padStart(2, "0")}`;
}

function localTimeToUtc(dateKey: string, time: string, timeZone: string, boundary: "start" | "end"): Date {
  const [year, month, day] = dateKey.split("-").map(Number);
  const [hour, minute] = time.split(":").map(Number);
  const desired = {
    year: year!,
    month: month!,
    day: day!,
    hour: hour!,
    minute: minute!,
  };
  const targetWallTime = Date.UTC(desired.year, desired.month - 1, desired.day, desired.hour, desired.minute);
  let guess = targetWallTime;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const observed = localParts(new Date(guess), timeZone);
    const observedWallTime = Date.UTC(observed.year, observed.month - 1, observed.day, observed.hour, observed.minute);
    const adjustment = targetWallTime - observedWallTime;
    if (adjustment === 0) break;
    guess += adjustment;
  }

  const matchingInstants: number[] = [];
  for (const offsetMinutes of [0, -120, -60, -30, 30, 60, 120]) {
    const candidate = guess + offsetMinutes * 60_000;
    const observed = localParts(new Date(candidate), timeZone);
    if (
      observed.year === desired.year &&
      observed.month === desired.month &&
      observed.day === desired.day &&
      observed.hour === desired.hour &&
      observed.minute === desired.minute
    ) {
      matchingInstants.push(candidate);
    }
  }
  if (matchingInstants.length === 0) {
    throw new Error("SLA business hours fall in a nonexistent local time");
  }
  return new Date(boundary === "start" ? Math.min(...matchingInstants) : Math.max(...matchingInstants));
}

export function parseSupportBusinessCalendar(value: unknown): SupportBusinessCalendar {
  const parsed = supportBusinessCalendarSchema.parse(value);
  if (parsed.mode === "BUSINESS_HOURS") {
    formatter(parsed.timeZone);
    const [startHour, startMinute] = parsed.startTime.split(":").map(Number);
    const [endHour, endMinute] = parsed.endTime.split(":").map(Number);
    if (startHour! * 60 + startMinute! >= endHour! * 60 + endMinute!) {
      throw new Error("SLA business hours must end after they start on the same local day");
    }
    if (new Set(parsed.workingDays).size !== parsed.workingDays.length) {
      throw new Error("SLA working days must be unique");
    }
    if (new Set(parsed.holidays).size !== parsed.holidays.length) {
      throw new Error("SLA holiday dates must be unique");
    }
  }
  return parsed;
}

function businessIntervalsForDate(
  dateKey: string,
  calendar: Extract<SupportBusinessCalendar, { mode: "BUSINESS_HOURS" }>,
): readonly [Date, Date][] {
  const [year, month, day] = dateKey.split("-").map(Number);
  const weekday = new Date(Date.UTC(year!, month! - 1, day!)).getUTCDay() || 7;
  if (!calendar.workingDays.includes(weekday) || calendar.holidays.includes(dateKey)) return [];
  return [[
    localTimeToUtc(dateKey, calendar.startTime, calendar.timeZone, "start"),
    localTimeToUtc(dateKey, calendar.endTime, calendar.timeZone, "end"),
  ]];
}

export function addBusinessMilliseconds(
  from: Date,
  milliseconds: number,
  inputCalendar: SupportBusinessCalendar,
): Date {
  if (!Number.isFinite(milliseconds) || milliseconds < 0) {
    throw new Error("SLA duration must be a non-negative finite value");
  }
  const calendar = parseSupportBusinessCalendar(inputCalendar);
  if (calendar.mode === "24x7") return new Date(from.getTime() + milliseconds);
  if (milliseconds === 0) return new Date(from);

  let remaining = milliseconds;
  let dateKey = dateKeyInZone(from, calendar.timeZone);
  for (let days = 0; days < 732; days += 1) {
    for (const [opensAt, closesAt] of businessIntervalsForDate(dateKey, calendar)) {
      const intervalStart = Math.max(from.getTime(), opensAt.getTime());
      const available = closesAt.getTime() - intervalStart;
      if (available <= 0) continue;
      if (remaining <= available) return new Date(intervalStart + remaining);
      remaining -= available;
    }
    dateKey = nextDateKey(dateKey);
  }
  throw new Error("SLA duration exceeds the supported business-calendar horizon");
}

export function businessMillisecondsBetween(
  start: Date,
  end: Date,
  inputCalendar: SupportBusinessCalendar,
): number {
  if (end.getTime() <= start.getTime()) return 0;
  const calendar = parseSupportBusinessCalendar(inputCalendar);
  if (calendar.mode === "24x7") return end.getTime() - start.getTime();

  let elapsed = 0;
  let dateKey = dateKeyInZone(start, calendar.timeZone);
  const finalDateKey = dateKeyInZone(end, calendar.timeZone);
  for (let days = 0; days < 732; days += 1) {
    for (const [opensAt, closesAt] of businessIntervalsForDate(dateKey, calendar)) {
      elapsed += Math.max(
        0,
        Math.min(end.getTime(), closesAt.getTime()) -
          Math.max(start.getTime(), opensAt.getTime()),
      );
    }
    if (dateKey === finalDateKey) return elapsed;
    dateKey = nextDateKey(dateKey);
  }
  throw new Error("SLA interval exceeds the supported business-calendar horizon");
}
