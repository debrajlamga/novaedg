import assert from "node:assert/strict";
import test from "node:test";
import sharp from "sharp";
import {
  CDN_IMAGE_INPUT_LIMIT_BYTES,
  compressCdnResponse,
  imageTransformCacheKey,
  resolveCdnPurgeStatus,
  transformCdnImage,
} from "./cdn-advanced.js";

test("Sharp pipeline creates real WebP and AVIF transformations", async () => {
  const source = await sharp({
    create: {
      width: 640,
      height: 320,
      channels: 3,
      background: { r: 32, g: 96, b: 160 },
    },
  }).png().toBuffer();
  const webp = await transformCdnImage({
    source,
    width: 320,
    format: "webp",
    quality: 82,
  });
  const avif = await transformCdnImage({
    source,
    width: 320,
    height: 160,
    format: "avif",
    quality: 82,
  });
  assert.equal((await sharp(webp).metadata()).format, "webp");
  assert.equal((await sharp(avif).metadata()).format, "heif");
  assert.equal((await sharp(webp).metadata()).width, 320);
  assert.equal((await sharp(avif).metadata()).height, 160);
});

test("image pipeline rejects malformed, oversized and decompression-limit inputs", async () => {
  await assert.rejects(
    transformCdnImage({
      source: Buffer.from("not an image"),
      width: 100,
      format: "webp",
      quality: 82,
    }),
  );
  await assert.rejects(
    transformCdnImage({
      source: new Uint8Array(CDN_IMAGE_INPUT_LIMIT_BYTES + 1),
      width: 100,
      format: "webp",
      quality: 82,
    }),
    /image_input_too_large/,
  );
  await assert.rejects(
    transformCdnImage({
      source: await sharp({
        create: { width: 2, height: 2, channels: 3, background: "#fff" },
      }).png().toBuffer(),
      width: 8193,
      format: "png",
      quality: 82,
    }),
    /image_width_invalid/,
  );
});

test("transformation cache keys include source and bounded parameters", () => {
  const key = imageTransformCacheKey(
    "00000000-0000-4000-8000-000000000001",
    "00000000-0000-4000-8000-000000000002",
    "a".repeat(64),
    { width: 320, height: 160, format: "webp", quality: 82 },
  );
  assert.match(key, /^[0-9a-f]{64}$/);
  assert.notEqual(key, imageTransformCacheKey(
    "00000000-0000-4000-8000-000000000001",
    "00000000-0000-4000-8000-000000000002",
    "a".repeat(64),
    { width: 321, height: 160, format: "webp", quality: 82 },
  ));
});

test("compression negotiates Brotli and Gzip and avoids unsafe representations", async () => {
  const body = Buffer.from("NOVAEDGE CDN ".repeat(200));
  const br = await compressCdnResponse({
    body,
    contentType: "text/plain; charset=utf-8",
    acceptEncoding: "gzip, br",
    alreadyEncoded: false,
    isRangeResponse: false,
  });
  assert.equal(br.encoding, "br");
  assert.equal(br.changed, true);
  assert.equal(br.vary, "Accept-Encoding");

  const gzip = await compressCdnResponse({
    body,
    contentType: "application/json",
    acceptEncoding: "gzip",
    alreadyEncoded: false,
    isRangeResponse: false,
  });
  assert.equal(gzip.encoding, "gzip");

  const identity = await compressCdnResponse({
    body,
    contentType: "text/plain",
    acceptEncoding: "br",
    alreadyEncoded: true,
    isRangeResponse: false,
  });
  assert.equal(identity.encoding, "identity");
  assert.equal(identity.changed, false);

  const binary = await compressCdnResponse({
    body,
    contentType: "application/octet-stream",
    acceptEncoding: "br",
    alreadyEncoded: false,
    isRangeResponse: false,
  });
  assert.equal(binary.encoding, "identity");
});

test("regional purge status is not globally complete until all acknowledgements confirm", () => {
  assert.equal(resolveCdnPurgeStatus([]), "PROPAGATING");
  assert.equal(resolveCdnPurgeStatus([
    { status: "COMPLETE", acknowledgedAt: new Date() },
    { status: "PENDING", acknowledgedAt: null },
  ]), "PARTIAL");
  assert.equal(resolveCdnPurgeStatus([
    { status: "COMPLETE", acknowledgedAt: new Date() },
    { status: "COMPLETE", acknowledgedAt: new Date() },
  ]), "COMPLETE");
  assert.equal(resolveCdnPurgeStatus([
    { status: "FAILED", acknowledgedAt: new Date() },
    { status: "FAILED", acknowledgedAt: new Date() },
  ]), "FAILED");
});
