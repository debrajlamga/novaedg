# M4.1 Monitoring Architecture

## Implemented

- Persistent `DomainMonitoringJob` database records.
- Persistent `DomainMonitorAttempt` history.
- Configurable interval from `DOMAIN_MONITOR_INTERVAL_MS`.
- Exponential retry delay for failures.
- Failure count and consecutive-failure tracking.
- Last success, failure and next-check timestamps.
- In-process worker scheduling that runs while the API process runs.

## Worker boundary

The worker is started by `startServer` and is process-local. It does not claim
24/7 monitoring unless the API process is continuously deployed and externally
supervised.

Container startup, remote deployment and process supervision remain unverified.
No queue, distributed lease, multi-instance leader election or persistent
outside process is implemented.
