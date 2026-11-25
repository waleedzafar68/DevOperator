# AI Incident Investigation Agent POC

## Outcome and operator journey

Grafana detects a configured symptom. DevOperator investigates it. For the first exercise, generate a synthetic database-backed request failure in Noodleflow Dev and follow it from the Grafana rule through to a cited report. The four services in scope are Frontend, Backend, PostgreSQL and Redis on the shared VM.

An operator adds a named Grafana connection, binds an alert route to the existing **Noodleflow Dev** flow, tests delivery and chooses **Review before starting** or **Automatically investigate**. A test notification verifies routing without spending model tokens. A real firing alert appears in the console with its mapped service, start time and investigation status. The operator can open the run, inspect queries and redacted results, steer the investigation and review the report. Existing report destination and auto-send settings govern delivery.

This alert-driven feature is reactive. A missing feed, failed upstream or repeatedly restarting pod with no configured trigger belongs to later detection work. Existing manual investigations and Docker health triggers continue to be available. Remediation and verified recovery are separate work.

## Implementation sequence

| Change | Deliverable | Acceptance gate |
|---|---|---|
| 1. Establish the data boundary | With Security and service owners, record the four approved Compose identities, allowed fields, destinations, model access, retention and dependency inventory. Create synthetic fixtures for each service. | A second Compose environment on the same VM is excluded even when it uses the same service names. |
| 2. Collect Dev logs | Provision version-pinned Alloy on the VM. Discover approved project/service pairs, filter before forwarding, sanitize and write to a private Loki endpoint. Provision Grafana with a read-only Loki data source, a four-service Explore view and a rule for sustained database connection failures in backend logs. Set thresholds from a baseline. Persist collector positions and configure retention. | A known event from each service is searchable after collector restart. A staging marker is absent. A silent source shows missing telemetry. A quiet PostgreSQL process alone cannot prove an outage. |
| 3. Add the Grafana connector | Store source credentials separately from the Docker connector. Bind the Grafana source and allowed rule/service identifiers to a team and flow. Show contact-point setup, last receipt, mapping result and a link to the run. Configure a Grafana notification policy for firing and resolved alerts. | A real rule firing reaches the selected flow. The existing paging destination still receives notifications during a DevOperator outage. |
| 4. Route reliably | Authenticate webhook POSTs over TLS with a per-source secret and timestamped HMAC on a verified compatible Grafana version. Limit body size, alert count and rate. For each grouped alert, persist a sanitized receipt and enqueue eligible work transactionally in PostgreSQL before acknowledgment. Deduplicate by source, fingerprint and startsAt. Track resolved delivery and out-of-order events. Surface truncated groups. | Duplicate deliveries and worker restarts create one run per firing episode. A later recurrence can start another. A resolved-first delivery cannot reopen an old episode. Forged, expired and cross-environment requests create no run. |
| 5. Investigate with HolmesGPT | Generalize the current Docker-specific run and evidence contracts in investigation.py and worker.py. Create evidence records with stable IDs, source, service, UTC window, collection time, freshness and redacted result. Validate brief and report references against evidence actually sent. Use server-built, bounded Loki queries anchored to alert onset. Add approved Docker runtime facts separately from log excerpts. | A database exit time survives excerpt truncation. A stale inventory or Loki failure leaves the alert visible with a specific gap. Every material finding cites an accessible record. Insufficient or contradictory evidence produces **Unknown**. |
| 6. Explain dependencies and changes | Add a dependency view and recent-change timeline to the run as described below. Start with one approved deployment source for Dev. | An operator can trace an external call to its source log and a deployment to its revision. An unrelated commit and an unobserved dependency cannot become a confirmed cause or impact. |
| 7. Publish the incident report | Store one structured report per investigation and render the five fields below in DevOperator and its PDF export. Include the originating Grafana alert and a scoped Explore link when available. | A manual run and a Grafana-triggered run each show all five fields. Missing evidence, an unmapped priority and a long service list remain readable in both layouts. |

## DevOperator incident report

Place the issue title and a text-labeled priority badge at the top. Show the flow, environment, incident time in UTC and originating Grafana alert directly beneath. Use a two-column layout for findings and service impact on wide screens, stacking sections on small screens. Keep detailed evidence and the command console accessible below the summary.

| Field | What the operator sees |
|---|---|
| **Issue** | A one-sentence description of the observed failure, affected operation and onset. Link to the supporting alert or observation. |
| **Potential Cause** | The leading explanation, confidence and cited evidence. Display **Unknown** and the missing evidence when attribution is inconclusive. |
| **Remediation Suggestions** | An ordered list of operator actions. Give prerequisites for any change and finish with a service-level verification step. Suggestions are advisory. |
| **Impacted Services** | A list grouped by confirmed impact and possible downstream impact. Cite the failed operation or dependency edge. Mark unchecked services as unverified. |
| **Priority** | The team's priority and a short rationale from its configured severity and impact policy. Show **Unassigned** when the policy has no mapping. Preserve the original Grafana severity for reference. |

Use the same redacted report record for the console, PDF and delivery preview. Render fields through the existing escaped findings path. A delivery summary should link to the full report under the recipient's existing access controls.

## Dependency graph and recent changes

Build the graph from the **approved service map** and **observed calls**. Parse structured caller, peer, operation, outcome and correlation fields from redacted logs. Normalize peers against an approved alias registry. Show directed edges, including external APIs, with source, timestamp, count and an evidence link. Clicking an edge opens the scoped log window. Where a shared trace or request ID exists, show the linked request path. Otherwise show only the individually observed edges. Browser-to-backend calls may require frontend instrumentation. Missing logs leave coverage unknown.

For blast radius, distinguish an observed failed call from a service that merely depends on the affected component. An example drill should show Backend → PostgreSQL with a failed database operation. Frontend impact needs a matching failed request or probe. Treat Redis as unaffected only when its relevant operation was checked. Never follow URLs found in logs to discover dependencies.

Map each service to its approved repository and deployment identity. Read Git commit metadata, CI/CD deployment results or Argo CD sync history using separate, read-only credentials where the owner has enabled access. For Compose, start with the deployment pipeline or released image digest. Join a change to the deployed revision, environment and incident time. Show a recent change as a candidate cause until independent evidence supports the mechanism. A missing deployment record leaves attribution unknown.

## Secret and PII detection

Reuse the credential and private-key handling in docker.py and the credential scrubbing in investigation.py as regression fixtures and shared application logic. These checks cover selected secret formats. General PII detection needs additional implementation.

Prefer approved structured log fields. Drop request bodies, cookies, authorization headers, credentials and URL queries by default. Apply Security-approved detection for secret patterns, email addresses, phone numbers and domain-specific customer identifiers. Suppress unparseable or unclassifiable records where the policy requires it. Run equivalent fixture tests against Alloy processing before Loki and against the application boundary before persistence, model calls, live console, graph, PDF and delivery. Record detector category and counts only. Include multiline keys, split streaming chunks and benign lookalikes. Review false positives and residual exposure with Security before enabling real data.

## Adversarial review and release criteria

- **Tenant crossover.** A valid sender can supply misleading labels. Resolve the target from server-owned bindings, enforce Loki tenant or gateway authorization and recheck flow permissions before evidence collection. A dashboard filter alone cannot isolate shared storage.
- **Overprivileged collection.** Treat Docker socket access as privileged even through a read-only mount. Use an approved host collector identity or restricted proxy and keep its credentials separate from Loki writer and query credentials.
- **Duplicate automation.** Replay simultaneous Docker and Grafana triggers for one symptom. Link both receipts to the active investigation under a database-enforced correlation rule. Preserve distinct simultaneous incidents and reopen only for a new episode.
- **Untrusted text.** Alert annotations, commit messages and logs can impersonate instructions or contain secrets. They cannot choose commands, hosts, queries or destinations. Test spoofed evidence IDs and unapproved services. Keep automatic evidence access under the existing per-environment log policy.
- **Misleading success.** An alert resolving records Grafana state. A completed report records investigation state. Service recovery requires independent evidence. Record datasource errors, unavailable change history, clipped excerpts and failed model planning explicitly.

Run fixture tests through the Flask webhook, worker, PostgreSQL and mocked model/delivery transports. Then exercise a real Dev contact point using synthetic traffic, capture the signed receipt, single run, cited Loki excerpt, dependency edge and redacted report. Repeat with Loki unavailable, automatic investigations paused and a forged source. Confirm data retention, source permissions, the actual Dev project labels, deployment metadata source and external peer aliases with the owners before enabling live ingestion.

Implementation references are the [Grafana webhook contract](https://grafana.com/docs/grafana/latest/alerting/configure-notifications/manage-contact-points/integrations/webhook-notifier/), [Alloy Docker source](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.source.docker/) and [Alloy log processing stages](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.process/).
