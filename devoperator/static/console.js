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
if (pending) window.setTimeout(() => window.location.assign(pending.dataset.connectorPending), 2500);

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
