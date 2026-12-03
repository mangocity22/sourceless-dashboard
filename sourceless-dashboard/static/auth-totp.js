(function () {
  const copyBtn = document.getElementById('copyRecoveryBtn');
  if (!copyBtn) return;
  copyBtn.addEventListener('click', async () => {
    const codes = Array.from(document.querySelectorAll('#recoveryGrid .recovery-item'))
      .map((el) => el.textContent.trim())
      .filter(Boolean)
      .join('\n');
    if (!codes) return;
    try {
      await navigator.clipboard.writeText(codes);
      copyBtn.textContent = 'Copied!';
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = codes;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      copyBtn.textContent = 'Copied!';
    }
  });
})();
