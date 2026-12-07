import assert from "node:assert/strict";
import test from "node:test";
import { validateReleaseManifest } from "./release-manifest.mjs";

function manifest() {
  const digest = "a".repeat(64);
  return {
    schemaVersion: 1,
    releaseId: "m20-test-1",
    sourceCommit: "b".repeat(40),
    createdAt: "2026-12-07T12:00:00.000Z",
    images: {
      api: `registry.example/novaedge/api@sha256:${digest}`,
      web: `registry.example/novaedge/web@sha256:${digest}`,
      worker: `registry.example/novaedge/worker@sha256:${digest}`,
      edgeProxy: `registry.example/novaedge/caddy@sha256:${digest}`,
    },
    database: {
      minimumSchemaMigration: "20261207100000_m20_expand",
      maximumSchemaMigration: "20261207110000_m20_contract",
      strategy: "expand-contract",
      rollbackCompatible: true,
    },
    deployment: {
      strategy: "rolling",
      automatic: false,
      minimumHealthyInstances: 1,
      healthCheckPath: "/health/ready",
      drainDelayMs: 3_000,
    },
    rollback: {
      previousReleaseId: "m20-test-0",
      automatic: false,
      requiresManualApproval: true,
    },
  };
}

test("release manifest accepts immutable images and manual compatibility gates", () => {
  assert.equal(validateReleaseManifest(manifest()).releaseId, "m20-test-1");
});

test("release manifest rejects mutable image tags", () => {
  const value = manifest();
  value.images.api = "registry.example/novaedge/api:latest";
  assert.throws(
    () => validateReleaseManifest(value),
    /images\.api must be pinned by sha256 digest/,
  );
});

test("release manifest rejects automatic deploy and unsafe migration rollback claims", () => {
  const automatic = manifest();
  automatic.deployment.automatic = true;
  assert.throws(
    () => validateReleaseManifest(automatic),
    /manual, health-gated rollout/,
  );

  const incompatible = manifest();
  incompatible.database.rollbackCompatible = false;
  assert.throws(
    () => validateReleaseManifest(incompatible),
    /database migration compatibility declaration is invalid/,
  );
});

test("release manifest rejects undeclared fields that could carry secrets", () => {
  const value = manifest();
  value.database.password = "not-allowed";
  assert.throws(() => validateReleaseManifest(value), /database must contain exactly/);
});
