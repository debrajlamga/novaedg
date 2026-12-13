import { createHash } from "node:crypto";
import sharp from "sharp";
import {
  brotliCompress,
  gzip,
  constants as zlibConstants,
} from "node:zlib";
import { promisify } from "node:util";

const brotli = promisify(brotliCompress);
const gzipAsync = promisify(gzip);

export interface ImageTransformInput {
  readonly source: Uint8Array;
  readonly width: number;
  readonly height?: number;
  readonly format: "webp" | "avif" | "jpeg" | "png";
  readonly quality: number;
}

export interface CdnCompressionInput {
  readonly body: Uint8Array;
  readonly contentType: string;
  readonly acceptEncoding: string | undefined;
  readonly alreadyEncoded: boolean;
  readonly isRangeResponse: boolean;
  readonly thresholdBytes?: number;
}

export interface CdnCompressionResult {
  readonly encoding: "br" | "gzip" | "identity";
  readonly body: Uint8Array;
  readonly vary: string;
  readonly changed: boolean;
}

export function resolveCdnPurgeStatus(
  acknowledgements: readonly {
    readonly status: "PENDING" | "PROPAGATING" | "PARTIAL" | "COMPLETE" | "FAILED" | "EXPIRED";
    readonly acknowledgedAt: Date | null;
  }[],
): "PENDING" | "PROPAGATING" | "PARTIAL" | "COMPLETE" | "FAILED" {
  if (acknowledgements.length === 0) return "PROPAGATING";
  const acknowledged = acknowledgements.filter((entry) => entry.acknowledgedAt !== null);
  if (acknowledged.length === 0) return "PROPAGATING";
  if (acknowledged.length < acknowledgements.length) return "PARTIAL";
  if (acknowledged.every((entry) => entry.status === "COMPLETE")) return "COMPLETE";
  if (acknowledged.every((entry) => entry.status === "FAILED")) return "FAILED";
  return "PARTIAL";
}

export const CDN_IMAGE_INPUT_LIMIT_BYTES = 20 * 1024 * 1024;
export const CDN_IMAGE_MAX_WIDTH = 8_192;
export const CDN_IMAGE_MAX_HEIGHT = 8_192;
export const CDN_IMAGE_MAX_PIXELS = 40_000_000;

export function imageTransformCacheKey(
  organizationId: string,
  applicationId: string,
  sourceHash: string,
  input: Omit<ImageTransformInput, "source">,
): string {
  return createHash("sha256")
    .update(organizationId).update("\0")
    .update(applicationId).update("\0")
    .update(sourceHash).update("\0")
    .update(String(input.width)).update("\0")
    .update(String(input.height ?? 0)).update("\0")
    .update(input.format).update("\0")
    .update(String(input.quality)).update("\0")
    .digest("hex");
}

export async function transformCdnImage(input: ImageTransformInput): Promise<Uint8Array> {
  if (input.source.byteLength <= 0) throw new Error("image_input_empty");
  if (input.source.byteLength > CDN_IMAGE_INPUT_LIMIT_BYTES) throw new Error("image_input_too_large");
  if (!Number.isInteger(input.width) || input.width < 1 || input.width > CDN_IMAGE_MAX_WIDTH) {
    throw new Error("image_width_invalid");
  }
  if (input.height !== undefined &&
    (!Number.isInteger(input.height) || input.height < 1 || input.height > CDN_IMAGE_MAX_HEIGHT)) {
    throw new Error("image_height_invalid");
  }
  if (!Number.isInteger(input.quality) || input.quality < 1 || input.quality > 100) {
    throw new Error("image_quality_invalid");
  }
  const metadata = await sharp(Buffer.from(input.source), {
    limitInputPixels: CDN_IMAGE_MAX_PIXELS,
  }).metadata();
  if (
    !metadata.width ||
    !metadata.height ||
    metadata.width > CDN_IMAGE_MAX_WIDTH ||
    metadata.height > CDN_IMAGE_MAX_HEIGHT ||
    metadata.width * metadata.height > CDN_IMAGE_MAX_PIXELS
  ) {
    throw new Error("image_dimensions_invalid");
  }
  const pipeline = sharp(Buffer.from(input.source), {
    limitInputPixels: CDN_IMAGE_MAX_PIXELS,
  }).rotate().resize({
    width: input.width,
    height: input.height,
    fit: "inside",
    withoutEnlargement: true,
  });
  switch (input.format) {
    case "webp":
      return new Uint8Array(await pipeline.webp({ quality: input.quality, effort: 4 }).toBuffer());
    case "avif":
      return new Uint8Array(await pipeline.avif({ quality: input.quality, effort: 4 }).toBuffer());
    case "jpeg":
      return new Uint8Array(await pipeline.jpeg({ quality: input.quality, mozjpeg: true }).toBuffer());
    case "png":
      return new Uint8Array(await pipeline.png({ compressionLevel: 9 }).toBuffer());
  }
}

function acceptedEncodings(value: string | undefined): readonly string[] {
  if (!value) return [];
  const weighted = value.split(",").map((part) => {
    const [name, ...params] = part.trim().toLowerCase().split(";");
    const q = params.find((param) => param.trim().startsWith("q="));
    const quality = q ? Number(q.trim().slice(2)) : 1;
    return { name: name!.trim().toLowerCase(), quality: Number.isFinite(quality) ? quality : 0 };
  }).filter((entry) => entry.quality > 0)
    .sort((left, right) => right.quality - left.quality);
  return weighted.map((entry) => entry.name);
}

export async function compressCdnResponse(input: CdnCompressionInput): Promise<CdnCompressionResult> {
  const threshold = input.thresholdBytes ?? 1024;
  const mediaType = input.contentType.split(";")[0]!.trim().toLowerCase();
  const compressible = /^(?:text\/|application\/(?:json|javascript|xml|xhtml\+xml|svg\+xml)|image\/svg\+xml)/u.test(mediaType);
  if (
    input.alreadyEncoded ||
    input.isRangeResponse ||
    !compressible ||
    input.body.byteLength < threshold
  ) {
    return { encoding: "identity", body: input.body, vary: "Accept-Encoding", changed: false };
  }
  const accepted = acceptedEncodings(input.acceptEncoding);
  if (accepted.includes("br")) {
    const body = await brotli(Buffer.from(input.body), {
      params: {
        [zlibConstants.BROTLI_PARAM_MODE]: zlibConstants.BROTLI_MODE_TEXT,
        [zlibConstants.BROTLI_PARAM_QUALITY]: 4,
        [zlibConstants.BROTLI_PARAM_SIZE_HINT]: input.body.byteLength,
      },
    });
    return { encoding: "br", body: new Uint8Array(body), vary: "Accept-Encoding", changed: true };
  }
  if (accepted.includes("gzip") || accepted.includes("x-gzip")) {
    const body = await gzipAsync(Buffer.from(input.body), { level: 6 });
    return { encoding: "gzip", body: new Uint8Array(body), vary: "Accept-Encoding", changed: true };
  }
  return { encoding: "identity", body: input.body, vary: "Accept-Encoding", changed: false };
}
