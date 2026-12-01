export type LogLevel = "info" | "error";

export function log(
  level: LogLevel,
  message: string,
  details: Record<string, string | number | boolean> = {},
): void {
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    message,
    ...details,
  };
  const output = JSON.stringify(entry);

  if (level === "error") {
    console.error(output);
    return;
  }

  console.log(output);
}
