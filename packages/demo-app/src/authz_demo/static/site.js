// Small conveniences for the Veritas pages: copy buttons, digits-only code fields, and the seed-user chips
// on the sign-in page. Text only; nothing from the page is run as HTML.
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

  for (const field of document.querySelectorAll("input[data-digits]")) {
    field.addEventListener("input", () => {
      const digits = field.value.replace(/\D/g, "").slice(0, 6);
      if (digits !== field.value) field.value = digits;
    });
  }

  const user = document.querySelector("input[name=username]");
  for (const chip of document.querySelectorAll("[data-fill-user]")) {
    chip.addEventListener("click", () => {
      if (!user) return;
      user.value = chip.dataset.fillUser;
      const password = document.querySelector("input[name=password]");
      (password || user).focus();
    });
  }
})();
