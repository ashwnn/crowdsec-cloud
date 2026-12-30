(() => {
  const key = "crowdsec-appearance";
  const root = document.documentElement;
  const apply = (choice) => {
    if (choice === "light" || choice === "dark") root.dataset.theme = choice;
    else delete root.dataset.theme;
  };
  try { apply(localStorage.getItem(key)); } catch {}
  document.addEventListener("DOMContentLoaded", () => {
    const control = document.querySelector("[data-theme-control]");
    if (!control) return;
    control.value = root.dataset.theme || "system";
    control.closest("label").hidden = false;
    control.addEventListener("change", () => {
      apply(control.value);
      try { localStorage.setItem(key, control.value); } catch {}
    });
  });
})();
