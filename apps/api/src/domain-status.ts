export type DomainVerificationState =
  | "PENDING"
  | "RUNNING"
  | "RETRY_SCHEDULED"
  | "VERIFIED"
  | "FAILED"
  | "EXPIRED"
  | null;

export type DomainDnsState =
  | "NOT_CONFIGURED"
  | "PENDING"
  | "ACTIVE"
  | "PAUSED"
  | "ERROR";

export type ManagedDomainStatus =
  | "PENDING_VERIFICATION"
  | "VERIFIED"
  | "VERIFICATION_FAILED"
  | "DNS_NOT_CONFIGURED"
  | "DNS_PENDING_ACTIVATION"
  | "DNS_ACTIVE"
  | "DNS_ERROR"
  | "PAUSED"
  | "REMOVED";

export function deriveDomainStatus(
  verificationStatus: DomainVerificationState,
  dnsZoneStatus: "PENDING" | "ACTIVE" | "PAUSED" | "ERROR" | null,
  removed = false,
): {
  readonly status: ManagedDomainStatus;
  readonly verificationStatus: DomainVerificationState;
  readonly dnsStatus: DomainDnsState;
} {
  const dnsStatus: DomainDnsState = dnsZoneStatus ?? "NOT_CONFIGURED";
  if (removed) {
    return { status: "REMOVED", verificationStatus, dnsStatus };
  }
  if (verificationStatus !== "VERIFIED") {
    return {
      status:
        verificationStatus === "FAILED"
          ? "VERIFICATION_FAILED"
          : "PENDING_VERIFICATION",
      verificationStatus,
      dnsStatus,
    };
  }
  if (dnsZoneStatus === "ACTIVE") {
    return { status: "DNS_ACTIVE", verificationStatus, dnsStatus };
  }
  if (dnsZoneStatus === "PAUSED") {
    return { status: "PAUSED", verificationStatus, dnsStatus };
  }
  if (dnsZoneStatus === "ERROR") {
    return { status: "DNS_ERROR", verificationStatus, dnsStatus };
  }
  if (dnsZoneStatus === "PENDING") {
    return { status: "DNS_PENDING_ACTIVATION", verificationStatus, dnsStatus };
  }
  return { status: "DNS_NOT_CONFIGURED", verificationStatus, dnsStatus };
}
