---
title: Operations
description: "Day-2 operations for naati: systemd units, zero-downtime reloads, performance tuning, structured logging, and troubleshooting."
weight: 4
---

Day-2 production management: systemd services, zero-downtime `SIGHUP` reloads, kernel tuning, observability, and troubleshooting.

{{< cards >}}
  {{< card link="systemd-and-signals" title="Systemd & Zero-Downtime Reloads" subtitle="Systemd units, zero-downtime SIGHUP reloads, log reopening, and graceful drains." icon="refresh" >}}
  {{< card link="performance-tuning" title="Performance Tuning" subtitle="Worker affinity, reuseport, sendfile/kTLS, upstream keepalive, and Linux sysctls." icon="lightning-bolt" >}}
  {{< card link="logging-and-monitoring" title="Logging & Monitoring" subtitle="Structured access logs, syslog, stub_status, and logrotate." icon="chart-bar" >}}
  {{< card link="troubleshooting" title="Troubleshooting" subtitle="Diagnosing config errors, fd limits, upstream resets, and TLS failures." icon="support" >}}
{{< /cards >}}
