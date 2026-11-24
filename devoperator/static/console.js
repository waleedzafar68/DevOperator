const search = document.querySelector('#container-search');
const filter = document.querySelector('#container-filter');
const rows = [...document.querySelectorAll('[data-container-row]')];

function updateInventory() {
  const query = search.value.trim().toLowerCase();
  const state = filter.value;
  let visible = 0;
  for (const row of rows) {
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
      status.textContent = run.status.charAt(0).toUpperCase() + run.status.slice(1);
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
        const logResults = logs.flatMap((log) => {
          const heading = document.createElement('h5');
          heading.textContent = log.container;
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
      updateText('[data-run-summary]', run.summary);
      updateText('[data-run-error]', run.error);
      if (!['queued', 'running'].includes(run.status)) {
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
