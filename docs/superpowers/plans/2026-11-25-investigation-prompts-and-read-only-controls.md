# Investigation prompts and read-only controls implementation plan

**Goal** — Let a flow owner approve the full set of supported read-only commands in one action and use one planning call to give Holmes an incident-specific investigation brief.

**Current behavior** — Docker flows expose individual reads and per-family selectors. The worker collects approved evidence and sends a largely fixed prompt to Holmes. The final request can include live operator guidance. The proposed change inserts planning after collection, when the logs and runtime facts are available.

## 1. Give “all read-only commands” precise behavior

- [ ] In `devoperator/docker.py`, define one versioned catalog for recent logs, startup logs, runtime inspection, project listing, lifecycle events, host diagnostics and audit records. Use the same catalog for rendering, POST validation, preview and collection.
- [ ] Add **All read-only commands** above the families in `templates/connector_ai.html` and `static/console.js`. Checking selects every supported read. Clearing removes all grants. Editing one child makes the master indeterminate. Display the effective command list before saving. Clearing every grant must save successfully and return the flow to inventory-only collection.
- [ ] Resolve the master selection server-side in `devoperator/__init__.py`. A platform admin can grant the full catalog, including host and audit reads. For a scoped admin, label the action **All permitted container reads** and show which families require a platform admin. Preserve previously authorized restricted settings on unrelated edits. Reject forged grants.
- [ ] Store the expanded IDs and catalog version. Existing flows retain their precise approvals. When the catalog gains a command, surface it for review before extending an existing grant. Keep target, SSH identity, destination/model, environment and per-run inventory-only restrictions in force.
- [ ] In `tests/test_ai_settings.py` and `tests/test_investigation_evidence.py`, cover select-all, clear-all, partial selection, legacy flows, restricted admins, catalog upgrades and inventory-only overrides. Verify the commands actually issued to a fake SSH transport.

## 2. Make investigation instructions editable per flow

- [ ] Add **Investigation focus** and **Use AI to prepare the Holmes brief** to the flow editor. Show the built-in instructions, a bounded editable focus field and a restore-default action. Preserve direct analysis for existing flows until an owner enables planning. Show that planning adds one model call per run.
- [ ] In `devoperator/investigation.py`, persist the focus, planning setting and prompt version with the workflow revision. Snapshot these for each run. Give the planner the trigger, UTC observation and incident times where known, flow and container scope, evidence IDs, availability, bounded redacted excerpts, and current operator questions. Distinguish the collection window from the actual incident window.
- [ ] Use a fixed final report structure covering impact, observed facts, likely cause and confidence, conflicting or missing evidence, and next checks. Require evidence citations for factual claims. Distinguish container health from service recovery and record actor attribution as unknown when unsupported. Reuse the existing completion checks.
- [ ] Test save/reload, default restoration, version drift and prompt construction. Verify that inventory-only runs contain no retained logs, even if another run previously collected them.

## 3. Add one planning call between collection and Holmes analysis

- [ ] Add a dedicated planning method to the Holmes adapter, separate from final report generation. For bundled Holmes, route the planning request through the same approved model alias and gateway revision. For an external adapter, expose planning only when it supports the contract. Show its capability in the editor.
- [ ] Request structured JSON with up to four investigation questions, their supporting evidence IDs, time-window gaps and uncertainties. Validate types, size, and IDs against the run. The worker builds the final Holmes prompt from validated fields, immutable instructions and original redacted evidence. The planning response cannot authorize tools, change targets or introduce a new evidence source.
- [ ] In `run_next`, record the planning attempt, enforce a 15-second planning budget, and account for that stage in the lease. Revalidate flow, model and scope before each outbound call. On invalid JSON, unknown references or timeout, record the reason and use the built-in brief with the same evidence. On revocation, stop. Preserve the existing steering follow-up and reuse the brief so steering cannot trigger another planning charge.
- [ ] In `tests/test_investigation.py` and `tests/test_model_gateway.py`, assert one planning request and one final request on the normal path. Cover a planner timeout, stale scope, instructions embedded in logs, missing evidence, and operator guidance arriving during planning.

## 4. Show the handoff and verify the result

- [ ] Extend `devoperator/findings.py` and `templates/investigation_activity.html` with **Prepare investigation brief** between collection and analysis. Show the validated questions, evidence references, model, elapsed time, and fallback reason when applicable. Keep the command console dedicated to commands and output. Apply the existing raw-evidence retention window to the brief.
- [ ] Replay the Noodleflow Dev Postgres case with fixtures. The snapshot shows an exited container, exit code 0, restart count 0 and an unavailable audit source. The brief should ask whether the evidence covers the 20:22 UTC exit and whether attribution is possible. The report must distinguish those facts from its hypothesis and identify the missing audit evidence.
- [ ] Run the repository’s PostgreSQL-backed unittest suite from `AGENTS.md`. Exercise manual and automatic runs with mocked providers and delivery channels. Verify master-checkbox behavior in the browser and confirm the approved commands, brief, final report and PDF agree for the same run.
