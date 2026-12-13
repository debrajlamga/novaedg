# Prompt 42 — Video/media transcoding + streaming ⏸ DEFERRED (expansion)

## Context

Registry NE-0021 (Expansion, Not Started): upload, storage, encoding/
transcoding, adaptive bitrate, HLS, thumbnails, player, playback analytics,
signed URLs, live streaming. Building blocks exist: object storage (Phase 5),
signed URLs, image optimization via Sharp (M27) — but no media pipeline
(ffmpeg workers, packaging) exists.

## Preconditions

- Object storage production-live with prompts 18/19/22 decisions applied.
- Media worker capacity plan (CPU-heavy transcoding must not starve
  api/worker — separate node pool decision).

## Task outline (when unblocked)

1. Design doc: ingest (multipart upload reuse), transcode ladder (resolutions/
   bitrates), HLS packaging, thumbnail extraction, storage layout in customer
   buckets, signed-URL playback, cost metering (storage + egress + transcode
   minutes).
2. MVP (VOD only): upload → async transcode job (persistent queue) → HLS
   renditions → signed playback URL → basic player embed → playback
   analytics (starts/bytes/errors via existing telemetry patterns).
3. Abuse controls: file-type sniffing (don't trust extensions), size/duration
   caps, transcode queue fairness per tenant.
4. Tests: sample videos (short fixtures) transcode correctly; corrupt media
   rejected cleanly; signed URL expiry enforced; tenant isolation on library.
5. Registry NE-0021 + WORKLOG per chunk. Live streaming is a separate
   follow-up design (RTMP/WebRTC ingest) — not in MVP.

## Acceptance criteria (MVP)

- Upload-to-playback works for a real short video on a custom domain with
  valid TLS; metering visible in dashboard/billing.

## Out of scope

- Live streaming, DRM, AI captions (separate decisions).
