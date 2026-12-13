import assert from "node:assert/strict";
import test from "node:test";
import {
  CustomerStorageError,
  canonicalizeObjectKey,
  validateBucketName,
} from "./customer-storage.js";

test("canonicalizeObjectKey accepts ordinary nested keys", () => {
  assert.equal(canonicalizeObjectKey("file.txt"), "file.txt");
  assert.equal(canonicalizeObjectKey("a/b/c-d_e.f"), "a/b/c-d_e.f");
  assert.equal(canonicalizeObjectKey("a b/c+d.txt"), "a b/c+d.txt");
});

test("canonicalizeObjectKey rejects traversal and malformed keys", () => {
  const invalid = [
    "",
    "/absolute.txt",
    "trailing/",
    "../escape.txt",
    "a/../b.txt",
    "a/./b.txt",
    "a//b.txt",
    "a\\b.txt",
    "a\0b.txt",
    "x".repeat(1025),
  ];
  for (const key of invalid) {
    assert.throws(
      () => canonicalizeObjectKey(key),
      (error: unknown) =>
        error instanceof CustomerStorageError && error.code === "INVALID_KEY",
      `expected INVALID_KEY for ${JSON.stringify(key)}`,
    );
  }
});

test("validateBucketName enforces DNS-label style names", () => {
  assert.equal(validateBucketName("media-assets"), "media-assets");
  assert.equal(validateBucketName("My.Bucket-1"), "my.bucket-1");
  const invalid = [
    "ab",
    "-leading-hyphen",
    "trailing-",
    "a..b",
    "192.168.0.1",
    "under_score",
    "has space",
    "x".repeat(64),
  ];
  for (const name of invalid) {
    assert.throws(
      () => validateBucketName(name),
      (error: unknown) =>
        error instanceof CustomerStorageError && error.code === "INVALID_BUCKET_NAME",
      `expected INVALID_BUCKET_NAME for ${JSON.stringify(name)}`,
    );
  }
});
