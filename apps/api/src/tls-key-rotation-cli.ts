import "dotenv/config";
import { Pool } from "pg";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import { rotateStoredTlsKeys } from "./tls-key-rotation.js";

async function main(): Promise<void> {
  const config = readConfig(process.env);
  const provider = config.tlsEncryptionKeyProvider;
  if (!provider) {
    throw new Error("Certificate encryption keyring is not configured");
  }
  const confirmation = process.env.TLS_KEY_ROTATION_CONFIRM_DATABASE?.trim();
  if (!confirmation) {
    throw new Error("Set TLS_KEY_ROTATION_CONFIRM_DATABASE to the intended database name");
  }

  const pool = new Pool({ connectionString: config.databaseUrl, max: 1 });
  const connection = await pool.connect();
  const prisma = createPrismaClient(config.databaseUrl);
  let locked = false;
  try {
    const identity = await connection.query<{ databaseName: string }>(
      "SELECT current_database() AS \"databaseName\"",
    );
    const databaseName = identity.rows[0]?.databaseName;
    if (!databaseName || databaseName !== confirmation) {
      throw new Error("Database identity does not match explicit rotation confirmation");
    }
    if (databaseName === "novaedge_m2_dev") {
      throw new Error("TLS key rotation is prohibited against novaedge_m2_dev");
    }
    const lockResult = await connection.query<{ locked: boolean }>(
      "SELECT pg_try_advisory_lock(94571092, 9) AS locked",
    );
    locked = lockResult.rows[0]?.locked === true;
    if (!locked) throw new Error("Another TLS key rotation is already running");

    const result = await rotateStoredTlsKeys(prisma, provider);
    console.info(JSON.stringify({
      rotationId: result.id,
      status: result.status,
      targetKeyVersion: provider.activeKeyVersion,
    }));
  } finally {
    if (locked) {
      await connection.query("SELECT pg_advisory_unlock(94571092, 9)");
    }
    connection.release();
    await pool.end();
    await prisma.$disconnect();
  }
}

void main().catch((error: unknown) => {
  console.error(JSON.stringify({
    errorCode: "tls_key_rotation_failed",
    errorType: error instanceof Error ? error.name : "UnknownError",
  }));
  process.exitCode = 1;
});
