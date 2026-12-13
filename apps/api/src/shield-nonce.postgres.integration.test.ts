import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import { PostgresShieldNonceStore } from "./shield-postgres-nonce-store.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";

const configured = Boolean(
  process.env.TEST_DATABASE_URL &&
  process.env.TEST_DATABASE_NAME &&
  process.env.TEST_DATABASE_RUN_ID &&
  process.env.TEST_DATABASE_SYSTEM_IDENTIFIER,
);

test(
  "PostgreSQL shield nonce store claims atomically across store instances (processes)",
  { skip: configured ? false : "requires verified disposable TEST_DATABASE_* environment", timeout: 60_000 },
  async (t) => {
    const databaseUrl = getTestDatabaseUrl();
    const prisma = createPrismaClient(databaseUrl);
    t.after(async () => {
      await prisma.$disconnect();
    });
    await verifyTestDatabaseIdentity(prisma, databaseUrl);

    const first = new PostgresShieldNonceStore(prisma);
    const second = new PostgresShieldNonceStore(prisma);
    await first.initialize();
    await second.initialize();

    const nonce = randomUUID();
    const nonceHash = createHash("sha256").update(nonce, "utf8").digest("hex");
    t.after(async () => {
      await prisma.originShieldNonce.deleteMany({
        where: { nonceHash },
      }).catch(() => undefined);
    });

    const now = Date.now();
    assert.equal(await first.claim(nonce, now), true);
    // A second shield process sharing the database must not accept the
    // same captured request again.
    assert.equal(await second.claim(nonce, now), false);
    assert.equal(await first.claim(nonce, now), false);
    assert.equal(await second.claim(randomUUID(), now), true);
  },
);
