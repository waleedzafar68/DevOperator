const search = document.querySelector('#container-search');
const filter = document.querySelector('#container-filter');


function updateInventory() {
  const query = search.value.trim().toLowerCase();
  const state = filter.value;
  let visible = 0;
  for (const row of document.querySelectorAll('[data-container-row]')) {
    const current = row.dataset.state;
    const needsAttention = row.dataset.health === 'unhealthy' || ['dead', 'restarting'].includes(current);
    const stopped = ['exited', 'dead', 'created'].includes(current);
    const matches = state === 'all' || state === current ||
      (state === 'attention' && needsAttention) || (state === 'stopped' && stopped);
    row.hidden = !matches || !row.dataset.search.toLowerCase().includes(query);
    if (!row.hidden) visible += 1;
  }
  document.querySelector('#container-count').textContent = `${visible} shown`;
  document.querySelector('#no-containers').hidden = visible > 0;
}

search?.addEventListener('input', updateInventory);
filter?.addEventListener('change', updateInventory);

const connectorKind = document.querySelector('#kind');
if (connectorKind) {
  const providerFields = document.querySelectorAll('[data-provider]');
  const updateProvider = () => {
    for (const group of providerFields) {
      group.hidden = group.dataset.provider !== connectorKind.value;
      group.disabled = group.hidden;
    }
  };
  connectorKind.addEventListener('change', updateProvider);
  updateProvider();
}

const pending = document.querySelector('[data-connector-pending]');
const investigation = document.querySelector('[data-investigation-feed]');
if (pending && !investigation) window.setTimeout(() => window.location.assign(pending.dataset.connectorPending), 2500);
if (investigation) {
  let failures = 0;
  let activityLength = investigation.querySelector('[data-run-events]').childElementCount;
  const status = investigation.querySelector('[data-run-status]');
  const updateText = (field, value) => {
    const element = investigation.querySelector(field);
    element.textContent = value || '';
    element.hidden = !value;
  };
  const poll = async () => {
    try {
      const response = await fetch(investigation.dataset.investigationFeed, {cache: 'no-store'});
      if ([401, 403, 404].includes(response.status)) {
        status.textContent = 'This activity is no longer available. Refresh to see the current run.';
        return;
      }
      if (!response.ok) throw new Error('Activity unavailable');
      const run = await response.json();
      failures = 0;
      const steering = document.querySelector('[data-steering-form]');
      if (steering && !run.guidance_open) steering.hidden = true;
      status.textContent = run.status.charAt(0).toUpperCase() + run.status.slice(1);
      investigation.querySelectorAll('[data-step-state]').forEach((element, index) => {
        const state = run.workflow_steps[index].state;
        element.textContent = state;
        element.dataset.stepState = state;
      });
      if (run.activity.length !== activityLength) {
        const events = investigation.querySelector('[data-run-events]');
        const items = run.activity.map((entry) => {
          const item = document.createElement('li');
          const time = document.createElement('time');
          time.dateTime = entry.at;
          time.textContent = `${entry.at.slice(11, 19)} UTC`;
          const message = document.createElement('span');
          message.textContent = entry.message;
          item.append(time, ' ', message);
          return item;
        });
        events.replaceChildren(...items);
        activityLength = run.activity.length;
        const evidence = investigation.querySelector('[data-run-evidence]');
        evidence.hidden = !run.evidence;
        const logs = run.evidence?.logs || [];
        evidence.querySelector('[data-run-logs]').hidden = logs.length === 0;
        const submissionMessages = {
          received: 'HolmesGPT returned a response to the request containing these exact excerpts.',
          attempted: 'These excerpts were prepared for the request. Delivery is unconfirmed.',
          prepared: 'These excerpts have not been submitted.',
        };
        evidence.querySelector('[data-excerpt-status]').textContent =
          submissionMessages[run.submission_state] || 'These are the excerpts recorded for this investigation.';
        const logResults = logs.flatMap((log) => {
          const heading = document.createElement('h5');
          heading.textContent = log.status === 'collected'
            ? `${log.container} · ${log.lines.length} excerpt lines` : log.container;
          const excerpt = document.createElement('pre');
          excerpt.className = 'investigation-evidence';
          excerpt.textContent = log.status === 'collected'
            ? log.lines.join('\n') || 'No log lines were returned in this window.'
            : log.reason;
          return [heading, excerpt];
        });
        evidence.querySelector('[data-log-results]').replaceChildren(...logResults);
        evidence.querySelector('[data-evidence-json]').textContent = run.evidence ? JSON.stringify(run.evidence, null, 2) : '';
      }
      const summary = investigation.querySelector('[data-run-summary]');
      if (run.summary_html) summary.innerHTML = run.summary_html;
      summary.hidden = !run.summary_html;
      updateText('[data-run-error]', run.error);
      if (!['queued', 'running'].includes(run.status)) {
        if (investigation.hasAttribute('data-run-detail')) {
          window.location.reload();
          return;
        }
        investigation.querySelector('[data-pending-finding]')?.remove();
        const button = document.querySelector('[data-run-request] button');
        if (button) button.disabled = false;
        return;
      }
    } catch {
      failures += 1;
      status.textContent = 'Live activity is temporarily unavailable.';
      if (failures >= 3) {
        status.textContent = 'Live activity is unavailable. Refresh to try again.';
        return;
      }
    }
    window.setTimeout(poll, 2000);
  };
  window.setTimeout(poll, 1000);
}

const authentication = document.querySelector('#auth-method');
const reportChannel = document.querySelector('#report-channel');
if (reportChannel) {
  const updateReportFields = () => {
    const transport = reportChannel.value === 'email' ? 'email' : 'webhook';
    for (const group of reportChannel.form.querySelectorAll('[data-report-fields]')) {
      group.hidden = group.disabled = group.dataset.reportFields !== transport;
    }
  };
  reportChannel.addEventListener('change', updateReportFields);
  updateReportFields();
}

if (authentication) {
  const passwordField = document.querySelector('#password-field');
  const passwordInput = document.querySelector('#ssh-password');
  const updateAuthentication = () => {
    passwordField.hidden = authentication.value !== 'password';
    passwordInput.disabled = passwordField.hidden;
    if (passwordField.hidden) passwordInput.value = '';
  };
  authentication.addEventListener('change', updateAuthentication);
  updateAuthentication();
}

document.querySelector('[data-copy]')?.addEventListener('click', async (event) => {
  const button = event.currentTarget;
  const field = document.getElementById(button.dataset.copy);
  const status = button.nextElementSibling;
  try {
    await navigator.clipboard.writeText(field.value);
    status.textContent = 'Copied.';
  } catch {
    field.select();
    status.textContent = 'Entry selected. Use your keyboard to copy it.';
  }
});
function enableContainerSelection(form, checkboxes, status, allowEmpty) {
  const limit = 50;
  const submit = form.querySelector('button[type="submit"]');
  const scope = form.querySelector('#flow-project');
  const picker = document.querySelector('[data-project-picker]');
  const project = scope || picker?.querySelector('[data-project-list]');
  const bulkSelect = picker?.querySelector('[data-select-project]');
  if (picker && !scope) {
    const projects = [...new Set(checkboxes.map(box => box.dataset.project).filter(Boolean))].sort();
    for (const name of projects) project.add(new Option(name, name));
  }
  if (picker) picker.hidden = project.options.length === 0;

  function updateCount() {
    const count = checkboxes.filter(box => box.checked && !box.disabled).length;
    submit.disabled = count > limit || (!allowEmpty && count === 0);
    status.textContent = count > limit ? `${count} selected. Remove ${count - limit} to continue.`
      : count === 0 && !allowEmpty ? `Select up to ${limit} containers to preview.`
      : `${count} of ${limit} containers selected`;
  }

  function applyScope() {
    for (const box of checkboxes) {
      const outside = scope.value === '__unassigned__' ? box.dataset.assigned === '1' : !scope.value || box.dataset.project !== scope.value;
      box.disabled = outside;
      box.closest('label').hidden = outside;
    }
    if (bulkSelect) bulkSelect.disabled = !checkboxes.some(box => !box.disabled);
    updateCount();
  }

  if (scope) {
    scope.addEventListener('change', applyScope);
    applyScope();
  }
  bulkSelect?.addEventListener('click', () => {
    for (const box of checkboxes) {
      if (!box.disabled && (scope || box.dataset.project === project.value)) box.checked = true;
    }
    updateCount();
  });
  checkboxes.forEach(box => box.addEventListener('change', updateCount));
  updateCount();
}

function bindInventorySelection() {
  const selectionForm = document.getElementById('investigation-selection');
  const selectionCount = document.getElementById('selection-count');
  if (selectionForm && selectionCount) {
    const boxes = [...document.querySelectorAll('input[form="investigation-selection"][name="container_id"]')];
    enableContainerSelection(selectionForm, boxes, selectionCount, false);
  }
}

bindInventorySelection();

const liveInventory = document.querySelector('[data-live-inventory]');
if (liveInventory) {
  const refreshInventory = async () => {
    if (document.hidden) return;
    const response = await fetch(liveInventory.dataset.liveInventory, {cache: 'no-store'});
    if (response.redirected || [401, 403, 404].includes(response.status)) {
      window.location.assign(response.redirected ? response.url : liveInventory.dataset.liveInventory);
      return;
    }
    if (!response.ok) return;
    const page = new DOMParser().parseFromString(await response.text(), 'text/html');
    const next = page.querySelector('[data-live-inventory]');
    if (!next || next.dataset.latestRun !== liveInventory.dataset.latestRun ||
        Boolean(next.querySelector('#investigation-selection')) !== Boolean(document.querySelector('#investigation-selection'))) {
      window.location.assign(liveInventory.dataset.liveInventory);
      return;
    }
    const tbody = liveInventory.querySelector('tbody');
    const nextBody = next.querySelector('tbody');
    if (nextBody.innerHTML !== liveInventory.dataset.lastRows) {
      const checked = new Set([...tbody.querySelectorAll('input:checked')].map(box => box.value));
      liveInventory.dataset.lastRows = nextBody.innerHTML;
      tbody.replaceChildren(...nextBody.children);
      for (const box of tbody.querySelectorAll('input')) box.checked = checked.has(box.value);
      const form = liveInventory.querySelector('#investigation-selection');
      if (form) form.replaceWith(next.querySelector('#investigation-selection'));
      bindInventorySelection();
      liveInventory.querySelector('#no-containers').textContent = next.querySelector('#no-containers').textContent;
      updateInventory();
    }
    for (const selector of ['.stats', '.connection-status time', '.topbar .mode']) {
      const current = document.querySelector(selector);
      const incoming = page.querySelector(selector);
      if (current && incoming && current.outerHTML !== incoming.outerHTML) current.replaceWith(incoming);
    }
  };
  const pollInventory = async () => {
    try { await refreshInventory(); }
    catch { /* Retry a transient network failure on the next poll. */ }
    window.setTimeout(pollInventory, 10000);
  };
  window.setTimeout(pollInventory, 10000);
}

const workflowForm = document.getElementById('workflow-settings');
const logCount = document.getElementById('log-selection-count');
if (workflowForm && logCount) {
  const boxes = [...workflowForm.querySelectorAll('input[name="log_container"]')];
  enableContainerSelection(workflowForm, boxes, logCount, true);
}
const flowPicker = document.querySelector('#active-flow');
if (flowPicker) {
  const form = flowPicker.form;
  form.querySelector('[data-open-flow]').hidden = true;
  flowPicker.addEventListener('change', () => form.requestSubmit());
}
