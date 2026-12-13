# NOVAEDGE Prompt Index

This index describes the prompt files in this repository. The files do not
declare version numbers or owner-approval metadata, so this index does not
claim that any file is an approved version. “Current repository copy” means
only that the listed path is the existing copy; it is not an approval record.

| Prompt | Milestone | Current status | Exact path | Purpose | Latest approved version | Lifecycle |
|---|---|---|---|---|---|---|
| Bug Fix Prompt | Any | Reusable template; no task instance or approval recorded | [`PROMPTS/bug-fix.md`](./bug-fix.md) | Reproduce and fix a reported bug with regression coverage and scoped validation | Not recorded; file is unversioned | Active template |
| Implement Approved Milestone | Any approved milestone | Reusable template; requires explicit user approval in each task | [`PROMPTS/implement-milestone.md`](./implement-milestone.md) | Implement only approved milestone/registry scope and update evidence | Not recorded; file is unversioned | Active template |
| Production Readiness Audit Prompt | Production readiness | Reusable audit template; not an authorization to change production | [`PROMPTS/production-audit.md`](./production-audit.md) | Assess release readiness and report evidence, risk, and go/no-go | Not recorded; file is unversioned | Active template |
| Independent Milestone Review | Any milestone | Reusable review template; approval/version not recorded | [`PROMPTS/review-milestone.md`](./review-milestone.md) | Review implementation, security, tests, product evidence, and regressions without silently fixing findings | Not recorded; file is unversioned | Active template |
| Start Milestone 0 | M0 | Historical prompt; no current M0 task identified | `PROMPTS/START_MILESTONE_0.md` | Establish the initial repository baseline and implement M0 | Not recorded; file is unversioned | Historical / archived in this index; source file retained |

There is no prompt file identified as the current approved work order for
M30 Phase 0 or the next product milestone. Keep generic templates distinct
from milestone-specific approved prompts. Preserve historical prompt files;
do not overwrite them when an owner approves a newer version.
