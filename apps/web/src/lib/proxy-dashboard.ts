export type ProxySyncStatus =
  | "PENDING"
  | "SYNCHRONIZING"
  | "SYNCHRONIZED"
  | "FAILED"
  | "RETRY_SCHEDULED"
  | "RUNTIME_UNAVAILABLE";

export function proxyStatusLabel(status: string | null | undefined): string {
  if (!status) return "Unknown";
  if (status === "RUNTIME_UNAVAILABLE") return "Runtime unavailable";
  if (status === "RETRY_SCHEDULED") return "Retry scheduled";
  if (status === "SYNCHRONIZED") return "Synchronized";
  if (status === "SYNCHRONIZING") return "Synchronizing";
  return status.charAt(0) + status.slice(1).toLowerCase();
}

export function proxyDesiredMatchesRuntime(
  desiredVersion: number | null | undefined,
  runtimeVersion: number | null | undefined,
  desiredHash: string | null | undefined,
  runtimeHash: string | null | undefined,
): boolean {
  if (desiredVersion === null || desiredVersion === undefined) return false;
  return desiredVersion === runtimeVersion &&
    Boolean(desiredHash) &&
    desiredHash === runtimeHash;
}

export function proxyApplicationHasUnsavedChanges(
  current: { readonly name: string; readonly slug: string; readonly description: string | null },
  draft: { readonly name: string; readonly slug: string; readonly description: string },
): boolean {
  return current.name !== draft.name ||
    current.slug !== draft.slug ||
    (current.description ?? "") !== draft.description;
}

export function proxyHttpsTlsIsValid(
  protocol: "HTTP" | "HTTPS",
  tlsVerification: boolean,
): boolean {
  return protocol !== "HTTPS" || tlsVerification;
}
