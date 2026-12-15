// The site works in the page itself; this opens dialogs, shows help, copies,
// follows a refresh and puts a returned form back as it was.
const root = document.documentElement;
try {
  const saved = localStorage.getItem("ceratine-threats-theme");
  if (saved === "light" || saved === "dark") root.dataset.theme = saved;
} catch {}

document.addEventListener("DOMContentLoaded", () => {
  const all = (q, at = document) => [...at.querySelectorAll(q)];

  document.querySelector("#theme")?.addEventListener("click", () => {
    const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("ceratine-threats-theme", root.dataset.theme); } catch {}
  });

  // Help behind its icon: on hover with a mouse, on a press with anything.
  let open = null, pinned = false, timer = 0;
  const hide = () => {
    if (!open) return;
    open.nextElementSibling.hidden = true;
    open.setAttribute("aria-expanded", "false");
    open = null;
    pinned = false;
  };
  const show = (button) => {
    if (open !== button) hide();
    const text = button.nextElementSibling;
    text.hidden = false;
    open = button;
    button.setAttribute("aria-expanded", "true");
    // Inside a dialog "fixed" still means the window: a dialog has no transform.
    const at = button.getBoundingClientRect(), box = text.getBoundingClientRect();
    const left = Math.max(12, Math.min(at.left, innerWidth - box.width - 12));
    const below = at.bottom + 6 + box.height < innerHeight;
    text.style.left = `${left}px`;
    text.style.top = `${below ? at.bottom + 6 : Math.max(12, at.top - box.height - 6)}px`;
  };
  for (const tip of all(".tip")) {
    const button = tip.firstElementChild;
    button.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (open === button && pinned) hide();
      else { show(button); pinned = true; }
    });
    tip.addEventListener("pointerenter", (e) => {
      if (e.pointerType !== "mouse") return;
      clearTimeout(timer);
      timer = setTimeout(() => { if (!pinned) show(button); }, 120);
    });
    tip.addEventListener("pointerleave", (e) => {
      if (e.pointerType !== "mouse") return;
      clearTimeout(timer);
      timer = setTimeout(() => { if (!pinned) hide(); }, 150);
    });
  }
  document.addEventListener("click", (e) => { if (open && !open.parentElement.contains(e.target)) hide(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && open) { hide(); e.stopPropagation(); e.preventDefault(); } }, true);
  addEventListener("scroll", hide, { passive: true });
  addEventListener("resize", hide);

  // Dialogs.
  const field = (form, name, values) => {
    for (const input of all(`[name="${CSS.escape(name)}"]`, form)) {
      if (input.name === "csrf" || input.name === "from" || input.name === "dialog") continue;
      if (input.type === "radio") input.checked = values.includes(input.value);
      else input.value = values[0] ?? "";
    }
  };
  const said = (dialog, text) => {
    for (const at of all("[data-said]", dialog)) at.textContent = text;
    for (const at of all("[data-one]", dialog)) at.hidden = text !== "1";
    for (const at of all("[data-many]", dialog)) at.hidden = text === "1";
  };
  const present = (dialog) => {
    dialog.showModal();
    // Into the first thing to fill in, or else on Cancel: never on the cross.
    (dialog.querySelector('input:not([type=hidden]):not([type=radio]), textarea') ?? dialog.querySelector("footer [data-close]"))?.focus();
  };
  const what = (dialog) => {
    const chosen = dialog.querySelector("[data-what] :checked")?.value;
    if (!chosen) return;
    for (const at of all("[data-for]", dialog)) at.hidden = at.dataset.for !== chosen;
  };
  for (const dialog of all("dialog")) {
    for (const b of all("[data-close]", dialog)) b.addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (e) => { if (e.target === dialog) dialog.close(); });
    dialog.querySelector("[data-what]")?.addEventListener("change", () => what(dialog));
    what(dialog);
  }
  for (const button of all("[data-dialog]")) {
    button.addEventListener("click", () => {
      const dialog = document.getElementById(button.dataset.dialog);
      const problem = dialog.querySelector("[data-problem]");
      problem.hidden = true;
      for (const [key, value] of Object.entries(button.dataset)) {
        if (key.startsWith("fill")) field(dialog, key.slice(4).toLowerCase(), [value]);
      }
      if (button.dataset.say !== undefined) said(dialog, button.dataset.say);
      present(dialog);
    });
  }

  // A form that came back: after the second factor, or because of an error.
  const draft = document.querySelector("#draft");
  if (draft) {
    const { dialog: id, error, form } = JSON.parse(draft.textContent);
    const dialog = id && document.getElementById(id);
    if (dialog instanceof HTMLDialogElement) {
      for (const [name, values] of Object.entries(form)) field(dialog, name, values);
      what(dialog);
      const key = form.customer?.[0] ?? form.admin?.[0] ?? form.sha256?.[0];
      const from = key && all(`[data-dialog="${CSS.escape(id)}"]`).find((b) => [b.dataset.fillCustomer, b.dataset.fillAdmin, b.dataset.fillSha256].includes(key));
      if (from?.dataset.say !== undefined) said(dialog, from.dataset.say);
      const problem = dialog.querySelector("[data-problem]");
      problem.textContent = error;
      problem.hidden = !error;
      present(dialog);
    }
  }
  if (location.search.match(/[?&](done|draft)=/)) {
    const url = new URL(location.href);
    url.searchParams.delete("done");
    url.searchParams.delete("draft");
    history.replaceState(null, "", url);
  }

  // A second press sends nothing twice.
  for (const form of all('form[method="post"]')) {
    form.addEventListener("submit", () => setTimeout(() => { for (const b of all("button", form)) b.disabled = true; }));
  }
  addEventListener("pageshow", (e) => { if (e.persisted) for (const b of all("form button")) b.disabled = false; });

  for (const select of all("[data-submit]")) select.addEventListener("change", () => select.form.requestSubmit());
  for (const row of all("tr[data-href]")) {
    row.addEventListener("click", (e) => {
      if (!e.target.closest("a,button") && !String(getSelection())) location.href = row.dataset.href;
    });
  }
  for (const button of all("[data-copy]")) {
    button.addEventListener("click", async () => {
      const word = button.textContent.trim();
      try {
        await navigator.clipboard.writeText(button.dataset.copy);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(button.parentElement.querySelector("code"));
        getSelection().removeAllRanges();
        getSelection().addRange(range);
        document.execCommand("copy");
      }
      button.classList.add("done");
      if (word) button.textContent = "Copied";
      setTimeout(() => { button.classList.remove("done"); if (word) button.textContent = word; }, 1500);
    });
  }

  // While a source is being read, look every two seconds and draw the page again
  // when that is over.
  const followed = all("[data-follow] [data-source], [data-follow][data-source]");
  if (followed.some((x) => x.dataset.state === "refreshing")) {
    const look = setInterval(async () => {
      if (document.hidden || document.querySelector("dialog[open]")) return;
      const answer = await fetch("/api/sources", { headers: { Accept: "application/json" } }).catch(() => null);
      if (!answer?.ok) return;
      const now = await answer.json();
      if (followed.some((x) => now[x.dataset.source] !== x.dataset.state)) { clearInterval(look); location.reload(); }
    }, 2000);
  }
});
