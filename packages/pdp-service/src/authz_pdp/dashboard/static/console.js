// Behaviour shared by every console page: copy buttons, filter forms that apply on change, and keyboard
// access to rows whose first cell holds the row's link. Text only; nothing from the page is run as HTML.
(function () {
  "use strict";

  for (const button of document.querySelectorAll("[data-copy]")) {
    button.addEventListener("click", async () => {
      const label = button.getAttribute("aria-label");
      try {
        await navigator.clipboard.writeText(button.dataset.copy);
        button.classList.add("done");
        button.setAttribute("aria-label", "Copied");
      } catch (e) {
        button.setAttribute("aria-label", "Copy failed: select the text instead");
      }
      setTimeout(() => {
        button.classList.remove("done");
        button.setAttribute("aria-label", label);
      }, 1600);
    });
  }

  // Selects apply at once; text fields apply on Enter (the browser's default submit).
  for (const form of document.querySelectorAll("form[data-autosubmit]")) {
    for (const select of form.querySelectorAll("select")) {
      select.addEventListener("change", () => form.requestSubmit());
    }
  }

  // A click anywhere on a linked row follows its first link, unless the click was on another control
  // or the user is selecting text.
  document.addEventListener("click", (event) => {
    const row = event.target.closest("tr.linked");
    if (!row || event.target.closest("a, button, input, select, textarea, summary")) return;
    if (String(window.getSelection())) return;
    const link = row.querySelector("a[href]");
    if (!link) return;
    if (event.ctrlKey || event.metaKey) window.open(link.href, "_blank", "noopener");
    else link.click();
  });
})();
