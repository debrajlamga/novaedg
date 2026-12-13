import { createHash } from "node:crypto";
import type { PrismaClient } from "./generated/prisma/client.js";
import {
  SHIELD_CLOCK_SKEW_MS,
  type ShieldNonceStoreLike,
} from "./shield-auth.js";

/**
 * Shared, atomic Origin Shield nonce store backed by PostgreSQL.
 *
 * The claim is a single INSERT ... ON CONFLICT DO NOTHING against the
 * OriginShieldNonce primary key, so two shield processes sharing a node
 * identity and a database cannot both accept the same captured request —
 * unlike per-process file stores with separate data directories, where
 * each replica's local files are invisible to the other.
 *
 * Retention (default 4× the 60 s skew window = 240 s) exceeds twice the
 * accepted timestamp span (120 s), so an expired-and-swept nonce can never
 * be replayed inside its valid timestamp window. Expired rows are swept
 * in bounded batches at startup and opportunistically during claims.
 */
export class PostgresShieldNonceStore implements ShieldNonceStoreLike {
  private claimsSinceSweep = 0;

  constructor(
    private readonly prisma: PrismaClient,
    private readonly retentionMs: number = SHIELD_CLOCK_SKEW_MS * 4,
  ) {}

  async initialize(): Promise<void> {
    await this.sweepExpired();
  }

  async claim(nonce: string, nowMs: number): Promise<boolean> {
    const nonceHash = createHash("sha256").update(nonce, "utf8").digest("hex");
    const rows = await this.prisma.$queryRaw<Array<{ nonceHash: string }>>`
      INSERT INTO "OriginShieldNonce" ("nonceHash", "claimedAt", "expiresAt")
      VALUES (${nonceHash}, ${new Date(nowMs)}, ${new Date(nowMs + this.retentionMs)})
      ON CONFLICT ("nonceHash") DO NOTHING
      RETURNING "nonceHash"
    `;
    this.claimsSinceSweep += 1;
    if (this.claimsSinceSweep >= 256) {
      this.claimsSinceSweep = 0;
      await this.sweepExpired().catch(() => undefined);
    }
    return rows.length > 0;
  }

  private async sweepExpired(): Promise<void> {
    await this.prisma.$executeRaw`
      DELETE FROM "OriginShieldNonce"
      WHERE "nonceHash" IN (
        SELECT "nonceHash" FROM "OriginShieldNonce"
        WHERE "expiresAt" < NOW()
        LIMIT 500
      )
    `;
  }
}
