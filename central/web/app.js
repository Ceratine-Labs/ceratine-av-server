const button = document.querySelector("#theme");
const saved = localStorage.getItem("ceratine-av-theme");
if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
button?.addEventListener("click", () => {
  const dark = document.documentElement.dataset.theme
    ? document.documentElement.dataset.theme === "dark"
    : matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "light" : "dark";
  localStorage.setItem("ceratine-av-theme", dark ? "light" : "dark");
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") document.querySelectorAll(".info[open]").forEach((x) => (x.open = false));
});
document.addEventListener("click", (e) => {
  document.querySelectorAll(".info[open]").forEach((x) => {
    if (!x.contains(e.target)) x.open = false;
  });
});
