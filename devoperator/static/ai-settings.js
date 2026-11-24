const flow = document.querySelector('[data-ai-flow]');

if (flow) {
  const steps = Array.from(flow.querySelectorAll('[role="tab"]'));

  function selectStep(selected) {
    for (const step of steps) {
      const active = step === selected;
      step.setAttribute('aria-selected', String(active));
      step.tabIndex = active ? 0 : -1;
      document.getElementById(step.getAttribute('aria-controls')).hidden = !active;
    }
  }

  for (const step of steps) {
    step.addEventListener('click', () => selectStep(step));
    step.addEventListener('keydown', (event) => {
      const index = steps.indexOf(step);
      let next;
      switch (event.key) {
        case 'ArrowLeft':
        case 'ArrowUp':
          next = steps[(index - 1 + steps.length) % steps.length];
          break;
        case 'ArrowRight':
        case 'ArrowDown':
          next = steps[(index + 1) % steps.length];
          break;
        case 'Home':
          next = steps[0];
          break;
        case 'End':
          next = steps[steps.length - 1];
          break;
        default:
          return;
      }
      event.preventDefault();
      selectStep(next);
      next.focus();
    });
  }
}

const aiProvider = document.getElementById('ai-provider');

if (aiProvider) {
  const providerHint = document.getElementById('ai-provider-hint');
  const modelAlias = document.getElementById('ai-model');
  const optional = document.getElementById('ai-model-optional');
  aiProvider.addEventListener('change', () => {
    const [selection] = aiProvider.selectedOptions;
    if (selection) {
      providerHint.textContent = selection.dataset.description;
      const managedAliases = document.getElementById('managed-models');
      const wasManaged = Array.from(managedAliases.options).some(option => option.value === modelAlias.value);
      if (!modelAlias.value || wasManaged) modelAlias.value = selection.dataset.managedAlias || '';
    }
    modelAlias.required = aiProvider.value !== 'holmes_default';
    modelAlias.placeholder = modelAlias.required ? 'Enter a configured alias' : 'Use the HolmesGPT default';
    optional.hidden = modelAlias.required;
  });
}

for (const row of document.querySelectorAll('[data-env-policy]')) {
  const allow = row.querySelector('[name="environments"]');
  const automatic = row.querySelector('[name="auto_environments"]');
  const logs = row.querySelector('[name="auto_log_environments"]');
  const applyPolicy = () => {
    automatic.disabled = !allow.checked;
    if (automatic.disabled) automatic.checked = false;
    logs.disabled = !automatic.checked;
    if (logs.disabled) logs.checked = false;
  };
  row.addEventListener('change', applyPolicy);
  applyPolicy();
}
