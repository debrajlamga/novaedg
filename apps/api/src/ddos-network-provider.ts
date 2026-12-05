export interface NetworkDdosTelemetry {
  readonly observedAt: Date;
  readonly sourceAddress?: string;
  readonly destinationAddress?: string;
  readonly protocol: "TCP" | "UDP" | "ICMP" | "OTHER";
  readonly packetsReceived: number;
  readonly bytesReceived: number;
  readonly newConnections?: number;
  readonly activeConnections?: number;
  readonly synPackets?: number;
}

export interface NetworkDdosMitigation {
  readonly id: string;
  readonly destinationAddress: string;
  readonly protocol?: "TCP" | "UDP" | "ICMP";
  readonly expiresAt: Date;
  readonly reason: string;
}

export interface DdosNetworkProtectionProvider {
  readTelemetry(input: {
    readonly destinationAddresses: readonly string[];
    readonly from: Date;
    readonly to: Date;
  }): Promise<readonly NetworkDdosTelemetry[]>;
  applyMitigation(
    mitigation: NetworkDdosMitigation,
  ): Promise<{ readonly providerReference: string }>;
  removeMitigation(providerReference: string): Promise<void>;
}
