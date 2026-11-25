function updateInventory() {
  const search = document.querySelector('#container-search');
  const filter = document.querySelector('#container-filter');
  if (!search || !filter) return;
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

document.addEventListener('input', event => {
  if (event.target.id === 'container-search') updateInventory();
});
document.addEventListener('change', event => {
  if (event.target.id === 'container-filter') updateInventory();
});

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
const planner = document.querySelector('[data-planner-models]');
if (planner) {
  const model = document.querySelector('#connector-model');
  const updatePlanner = () => {
    planner.disabled = planner.dataset.bundled !== '1' ||
      !JSON.parse(planner.dataset.plannerModels).includes(model.value || planner.dataset.defaultModel);
  };
  model.addEventListener('change', updatePlanner);
  updatePlanner();
  document.querySelector('[data-reset-focus]').addEventListener('click', () => {
    document.querySelector('#flow-focus').value = '';
  });
}
const masterLabel = document.querySelector('[data-read-master]');
const readMembers = [...document.querySelectorAll('[data-family-member]:enabled')];
function syncMaster() {
  if (!masterLabel) return;
  const master = masterLabel.querySelector('input');
  master.checked = readMembers.length > 0 && readMembers.every(input => input.checked);
  master.indeterminate = !master.checked && readMembers.some(input => input.checked);
  const selected = [...document.querySelectorAll('[data-family-member]:checked')];
  document.querySelector('[data-read-summary]').textContent = selected.length
    ? selected.map(input => input.closest('label').textContent.trim()).join(' · ') : 'Inventory only';
}
if (masterLabel && readMembers.length) {
  masterLabel.hidden = false;
  masterLabel.querySelector('input').addEventListener('change', event => {
    const checked = event.target.checked;
    readMembers.forEach(input => { input.checked = checked; });
    readMembers.forEach(input => input.dispatchEvent(new Event('change')));
  });
}
document.querySelectorAll('[data-command-family]').forEach(family => {
  const label = family.querySelector('[data-family-toggle]');
  const toggle = label.querySelector('input');
  const members = [...family.querySelectorAll('[data-family-member]:enabled')];
  if (!members.length) return;
  label.hidden = false;
  function sync() {
    toggle.checked = members.every(member => member.checked);
    toggle.indeterminate = !toggle.checked && members.some(member => member.checked);
    syncMaster();
  }
  toggle.addEventListener('change', () => { members.forEach(member => { member.checked = toggle.checked; }); syncMaster(); });
  members.forEach(member => member.addEventListener('change', sync));
  sync();
});
if (pending && !investigation && (!document.querySelector('[data-live-inventory]') || pending.closest('.recovery-action'))) window.setTimeout(() => window.location.assign(pending.dataset.connectorPending), 2500);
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
      const output = investigation.querySelector('[data-command-output]');
      if (output && run.transcript && output.textContent !== run.transcript) {
        const follow = output.scrollHeight - output.scrollTop - output.clientHeight < 16;
        output.textContent = run.transcript;
        if (follow) output.scrollTop = output.scrollHeight;
      }
      const brief = run.brief;
      const panel = investigation.querySelector('[data-brief-panel]');
      if (panel) {
        panel.hidden = !brief;
        if (brief) {
          panel.querySelector('[data-brief-meta]').textContent = brief.status === 'cached'
            ? 'Flow diagram reused' : brief.model + ' · ' + brief.seconds + 's';
          const rows = [
            ...(brief.questions || []).map(q => q.question + ' (' + q.evidence_ids.join(', ') + ')'),
            ...(brief.window_gaps || []).map(gap => 'Time window · ' + gap),
            ...(brief.uncertainties || []).map(gap => 'Uncertainty · ' + gap),
            ...(brief.reason ? [(brief.status === 'fallback' ? 'Using built-in instructions. ' : '') + brief.reason] : []),
          ];
          panel.querySelector('[data-brief-items]').replaceChildren(...rows.map(row => {
            const li = document.createElement('li');
            li.textContent = row;
            return li;
          }));
        }
      }
      const consoleState = investigation.querySelector('[data-console-state]');
      if (consoleState) consoleState.textContent = ['queued','running'].includes(run.status) ? 'Live' : 'Recorded';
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
          prepared: run.planner_submission ? 'Brief preparation was requested with these excerpts. Final analysis has not been requested.' : 'These excerpts have not been submitted.',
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
document.querySelector('.service-dependencies')?.addEventListener('click', (event) => {
  const link = event.target.closest('a');
  const observation = link && document.getElementById(link.hash.slice(1));
  const evidence = observation?.closest('details');
  if (evidence) evidence.open = true;
});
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

const flowProject = document.getElementById('flow-project');
if (flowProject) {
  function filterExpectedContainers() {
    for (const box of document.querySelectorAll('[name="expected_running"]')) {
      box.disabled = flowProject.value === '__unassigned__' ? box.dataset.assigned === '1'
        : !flowProject.value || box.dataset.project !== flowProject.value;
      box.closest('label').hidden = box.disabled;
    }
  }
  flowProject.addEventListener('change', filterExpectedContainers);
  filterExpectedContainers();
}

const runList = document.getElementById('investigation-list');
if (runList) {
  async function refreshRuns() {
    try {
      if (document.hidden) return;
      const response = await fetch(location.href, {cache: 'no-store'});
      if (response.redirected) { location.assign(response.url); return; }
      if (!response.ok) return;
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      const next = page.getElementById('investigation-list');
      if (next && next.innerHTML !== runList.innerHTML) runList.replaceChildren(...next.children);
    } catch { /* Retry at the next refresh. */ }
    finally { setTimeout(refreshRuns, 5000); }
  }
  setTimeout(refreshRuns, 5000);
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
  let lastInventory = liveInventory.innerHTML;
  const fragmentCache = new Map();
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
    if (!next) return;
    if (lastInventory !== next.innerHTML) {
      const search = liveInventory.querySelector('#container-search')?.value || '';
      const filter = liveInventory.querySelector('#container-filter')?.value || 'all';
      const project = liveInventory.querySelector('[data-project-list]')?.value;
      const checked = new Set([...liveInventory.querySelectorAll('input:checked')].map(box => box.value));
      const focus = document.activeElement;
      const focusId = focus?.id;
      const focusedContainer = focus?.name === 'container_id' ? focus.value : null;
      const caret = focusId === 'container-search' ? focus.selectionStart : null;
      lastInventory = next.innerHTML;
      liveInventory.replaceChildren(...next.children);
      for (const box of liveInventory.querySelectorAll('[name="container_id"]')) box.checked = checked.has(box.value);
      bindInventorySelection();
      const projectSelect = liveInventory.querySelector('[data-project-list]');
      if (projectSelect && [...projectSelect.options].some(option => option.value === project)) projectSelect.value = project;
      const field = liveInventory.querySelector('#container-search');
      if (field) {
        field.value = search;
        liveInventory.querySelector('#container-filter').value = filter;
        updateInventory();
      }
      const restore = focusedContainer ? [...liveInventory.querySelectorAll('[name="container_id"]')].find(
        box => box.value === focusedContainer) : focusId && liveInventory.querySelector('#' + CSS.escape(focusId));
      restore?.focus({preventScroll: true});
      if (restore && caret !== null) restore.setSelectionRange(caret, caret);
    }
    const refreshButton = document.querySelector('button.refresh');
    const nextButton = page.querySelector('button.refresh');
    if (refreshButton && nextButton) refreshButton.disabled = nextButton.disabled;
    for (const selector of ['.connection-status', '.connector-readiness', '.topbar .mode', '#live-run-history']) {
      const current = document.querySelector(selector);
      const incoming = page.querySelector(selector);
      if (current && incoming && fragmentCache.get(selector) !== incoming.innerHTML) {
        fragmentCache.set(selector, incoming.innerHTML);
        const expanded = current.querySelector('details')?.open;
        current.replaceChildren(...incoming.childNodes);
        if (expanded && current.querySelector('details')) current.querySelector('details').open = true;
      }
    }
  };
  const pollInventory = async () => {
    try { await refreshInventory(); }
    catch { /* Retry a transient network failure on the next poll. */ }
    window.setTimeout(pollInventory, 5000);
  };
  window.setTimeout(pollInventory, 5000);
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

const dependencyDialog = document.querySelector('[data-dependency-review]');
if (dependencyDialog) {
  document.querySelector('[data-review-open]').onclick = () => dependencyDialog.showModal();
  dependencyDialog.querySelector('[data-review-close]').onclick = () => dependencyDialog.close();
  for (const form of dependencyDialog.querySelectorAll('form')) {
    const select = form.elements.provider;
    const fields = form.querySelector('[data-new-provider]');
    const update = () => {
      fields.hidden = fields.disabled = select.value !== '+';
      form.elements.name.required = !fields.disabled;
    };
    select.addEventListener('change', update);
    update();
  }
  dependencyDialog.showModal();
}

document.querySelectorAll('.dependency-topology a[href^="#connection-"], .map-detail a[href^="#docker-logs-"]').forEach(link => {
  link.addEventListener('click', () => {
    const target = document.getElementById(link.getAttribute('href').slice(1));
    const details = target?.closest('details');
    if (details) details.open = true;
  });
});

// Export the complete SVG, including connections outside the scroll viewport.
document.addEventListener('click', async event => {
  const button = event.target.closest('[data-export-graph]');
  if (!button) return;
  const figure = button.closest('figure');
  const source = figure.querySelector('svg');
  const status = figure.querySelector('[data-export-status]');
  button.disabled = true;
  let svgUrl;
  try {
    const copy = source.cloneNode(true);
    const originals = source.querySelectorAll('*');
    const attributes = ['fill', 'stroke', 'stroke-width', 'stroke-dasharray', 'paint-order',
      'font-size', 'font-weight', 'font-family', 'text-anchor'];
    copy.querySelectorAll('*').forEach((el, i) => {
      const style = getComputedStyle(originals[i]);
      for (const attr of attributes) el.setAttribute(attr, style.getPropertyValue(attr));
      el.removeAttribute('href');
    });
    const bounds = source.viewBox.baseVal;
    const scale = Math.min(2, 8192 / bounds.width, 8192 / bounds.height,
      Math.sqrt(16000000 / (bounds.width * bounds.height)));
    const canvas = document.createElement('canvas');
    canvas.width = Math.ceil(bounds.width * scale);
    canvas.height = Math.ceil(bounds.height * scale);
    svgUrl = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(copy)], {type: 'image/svg+xml'}));
    const img = new Image();
    img.src = svgUrl;
    await img.decode();
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const png = await new Promise(resolve => canvas.toBlob(resolve, 'image/png'));
    if (!png) throw new Error('PNG unavailable');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(png);
    link.download = 'service-dependency-graph.png';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    status.textContent = '';
  } catch {
    status.textContent = 'PNG export failed. Try downloading the graph again.';
  } finally {
    if (svgUrl) URL.revokeObjectURL(svgUrl);
    button.disabled = false;
  }
});

const connectionRows = document.querySelector('[data-connection-rows]');
if (connectionRows) {
  const addButton = connectionRows.parentElement.querySelector('[data-add-link]');
  addButton.addEventListener('click', () => {
    const row = connectionRows.firstElementChild.cloneNode(true);
    row.querySelectorAll('select').forEach(select => { select.value = ''; });
    connectionRows.append(row);
    row.querySelector('select').focus();
  });
  connectionRows.addEventListener('click', event => {
    const button = event.target.closest('[data-discard-link]');
    if (!button) return;
    const row = button.closest('.service-link-row');
    if (connectionRows.childElementCount > 1) {
      row.remove();
      addButton.focus();
    } else {
      row.querySelectorAll('select').forEach(select => { select.value = ''; });
      row.querySelector('select').focus();
    }
  });
}
