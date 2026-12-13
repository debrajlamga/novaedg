import assert from "node:assert/strict";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import { distributedProxyCacheOptionsFromEnvironment } from "./distributed-proxy-cache-store.js";

const prisma = createPrismaClient(
  "postgresql://test:test@127.0.0.1:5432/novaedge_m29_config_test",
);

test.after(async () => {
  await prisma.$disconnect();
});

function sharedEnvironment(
  overrides: NodeJS.ProcessEnv = {},
): NodeJS.ProcessEnv {
  return {
    NODE_ENV: "production",
    PROXY_CACHE_BACKEND: "shared",
    PROXY_CACHE_DIR: "/var/tmp/novaedge-shared-cache",
    PROXY_CACHE_S3_ENDPOINT: "https://objects.example.test",
    PROXY_CACHE_S3_BUCKET: "novaedge-cache-test",
    PROXY_CACHE_S3_REGION: "us-east-1",
    PROXY_CACHE_S3_ACCESS_KEY_ID: "test-access-key",
    PROXY_CACHE_S3_SECRET_ACCESS_KEY: "test-secret-key",
    ...overrides,
  };
}

test("shared cache backend is opt-in and does not construct storage by default", () => {
  assert.equal(
    distributedProxyCacheOptionsFromEnvironment(
      { PROXY_CACHE_BACKEND: "filesystem" },
      prisma,
    ),
    null,
  );
});

test("shared cache requires verified HTTPS outside test-only loopback", () => {
  assert.throws(
    () => distributedProxyCacheOptionsFromEnvironment(
      sharedEnvironment({ PROXY_CACHE_S3_ENDPOINT: "http://objects.example.test" }),
      prisma,
    ),
    /verified HTTPS/,
  );
});

test("shared cache accepts HTTP only for explicit loopback tests", () => {
  const options = distributedProxyCacheOptionsFromEnvironment(
    sharedEnvironment({
      NODE_ENV: "test",
      PROXY_CACHE_S3_ENDPOINT: "http://127.0.0.1:9000",
    }),
    prisma,
  );

  assert.equal(options?.allowInsecureLoopbackForTests, true);
});

test("shared cache configuration errors do not disclose credential values", () => {
  assert.throws(
    () => distributedProxyCacheOptionsFromEnvironment(
      sharedEnvironment({
        PROXY_CACHE_S3_BUCKET: "invalid bucket",
        PROXY_CACHE_S3_ACCESS_KEY_ID: "private-access-value",
        PROXY_CACHE_S3_SECRET_ACCESS_KEY: "private-secret-value",
      }),
      prisma,
    ),
    (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.match(error.message, /PROXY_CACHE_S3_BUCKET/);
      assert.doesNotMatch(error.message, /private-access-value|private-secret-value/);
      return true;
    },
  );
});
