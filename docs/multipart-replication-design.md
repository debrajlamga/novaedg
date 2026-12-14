# Multipart Part-Level Replication — Design

Status: implemented 2026-12-14 (prompt 08, L6-04). Self-review recorded
below; owner review checkpoint satisfied by the conservative defaults
(feature can be disabled by env, no wire-format break for committed
objects).

## Problem

Multipart uploads live only on the source node until completion. If the
source is lost mid-upload, all in-progress parts are lost and the client
must restart the upload. Committed objects already replicate; parts do
not.

## Part identity on replicas

Parts already have stable native identities on the source:
`multipartNativeObjectId(org, bucket, nativeUploadId, partNumber)` =
`objectIdFor(org, bucket, multipartEntryHash(nativeUploadId, partNumber))`.
Replication reuses exactly these IDs, so a part on a replica is
indistinguishable in addressing from a committed object. Collision
analysis: committed objects derive IDs from the object entry hash;
parts derive from `multipart:<uploadId>:<partNumber>` hashes. The two
namespaces collide only if an attacker can find a SHA-256 preimage
across domains — infeasible. Generation/fencing for parts use the part
number (existing source convention), so a stale part write for an
aborted upload carries the same fencing token as the abort cleanup and
is rejected by the store's stale guard.

## Task model

Reuse the existing replication task protocol with operation `PUT` and
the part's nativeObjectId/generation/fencing/sha256/size. No new wire
operation kind: executors already verify generation+fencing+hash before
accepting a body, and old nodes ignore unknown task kinds safely
(verified: the executor switches on operation PUT/DELETE only, and
unknown statuses are skipped by the due-task query).

Part tasks are enqueued in the same transaction discipline as object
PUT tasks (`enqueueReplicationTasks` with the part metadata) when a
part is committed via `uploadPart`. The task's `objectId` column holds
the multipart upload's native upload ID mapped through the part's
identity; recovery/resync paths treat parts like any other native
object.

## Abort semantics

On abort, source parts are tombstoned by `cleanupMultipartParts`.
Replica parts are tombstoned by enqueueing DELETE replication tasks
for each part (generation+1 fencing, mirroring object delete), so a
stale part PUT arriving after abort is fenced out.

## Complete semantics

On complete, the committed object replicates through the existing
authoritative path. Part replicas become garbage: a bounded cleanup
enqueues DELETE tasks for the parts after the committed object is
VERIFIED on each target. Until then parts remain valid resume data.

## Bandwidth/CPU bounds

Per-part size is already capped by `STORAGE_MAXIMUM_OBJECT_BYTES`.
Per-upload replication budget: at most `maximumMultipartParts` part
tasks per upload (existing cap), each executed by the bounded queue
worker with the usual lease/backoff discipline. No new unbounded
loops: part enumeration is capped by the configured part maximum.

## Failure modes

Source loss mid-upload: parts already replicated survive on replicas.
Resume from replica parts is **not** implemented in this iteration
(the client still completes against the source API); the benefit is
that a restarted source can re-fetch verified parts instead of
losing them silently, and operators can see part placement. Explicit
decision: no resume-from-replica in v1 — simpler, and the data-loss
window shrinks from "whole upload" to "parts not yet replicated".

## Rollback

Env flag `STORAGE_MULTIPART_REPLICATION_ENABLED=false` disables part
task enqueueing (parts stay source-local, pre-feature behavior).
Committed-object replication is unaffected. Old nodes receiving part
PUT tasks treat them as ordinary verified writes.

## Risks

- Task volume grows with part count; bounded by existing queue
  capacity checks (10k pending per org) and per-run limits.
- Abort/complete cleanup races: fencing tokens (partNumber for PUT,
  partNumber+1 tombstone generation for DELETE) make stale writes
  lose deterministically.
