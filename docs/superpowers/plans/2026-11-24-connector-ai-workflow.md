# Connector AI Workflow Implementation Plan

**Goal**. Give each connector its own AI policy, add scoped Docker logs, and show actual worker activity during investigations.

**Architecture**. Keep the HolmesGPT connection and environment policy shared. Store connector overrides and the latest run in the existing database. DevOperator collects evidence before submitting it to HolmesGPT. The run records the evidence sent and the outcome of each stage.

## Implementation

- [x] Test and add a connector AI settings page with pause, inherited or approved model, and a Docker evidence profile. Give connector admins write access and enforce the global environment policy on every run. Keep Airflow settings visible with its investigation availability stated explicitly.
- [x] Add the managed SSH Docker evidence read. Use a verified password connection and one explicitly configured container name resolved to the full ID in fresh inventory. Read restart and exit observations plus at most 200 timestamped log lines, defaulting to 15 minutes. Bound output and execution time, redact common secret patterns, and represent missing evidence explicitly. Bind log approval to the SSH connection, bundled HolmesGPT connection and effective named model.
- [x] Record queue, inventory, log collection, HolmesGPT request, findings, and terminal failures. Expose a connector-scoped endpoint and poll it while the run is active. Render plain-text evidence and findings. Protect evidence with connector operator access and expire it with the run.
- [x] Verify the bundled HolmesGPT 0.47.0 chat contract against Compose. Keep the existing external investigation endpoint contract for inventory. Require bundled HolmesGPT for logs, with toolsets disabled. Keep recovery approval and verification separate from AI.
- [x] Review concurrent settings edits, replacement or expiry of runs, access controls, command and output safety, and historical database compatibility. Run the local and PostgreSQL test suites and smoke-test the running Compose app.
- [x] Extend the Docker evidence scope to five explicitly selected container names. Split the run’s line budget across approved names, keep per-container evidence and unavailable reasons, and retain existing single-container approvals.

## Files

- `devoperator/investigation.py` stores per-connector settings and run progress and calls HolmesGPT.
- `devoperator/docker.py`, `devoperator/managed_ssh.py`, and `devoperator/worker.py` implement the bounded Docker evidence read.
- Flask routes, templates, and browser polling expose settings and progress.
- Tests cover redaction, stale policy, partial evidence, and authorization. README documents setup and data flow.
