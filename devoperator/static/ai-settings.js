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
    if (selection) providerHint.textContent = selection.dataset.description;
    modelAlias.required = aiProvider.value !== 'holmes_default';
    modelAlias.placeholder = modelAlias.required ? 'Enter a configured alias' : 'Use the HolmesGPT default';
    optional.hidden = modelAlias.required;
  });
}
