// Runs before first paint (classic script in <head>) so the page never flashes the wrong theme.
// A saved choice wins; otherwise follow the OS setting. The choice stays in this browser only.
(function () {
  var saved = null;
  try { saved = localStorage.getItem("sockit-theme"); } catch (e) { /* storage blocked */ }
  var dark = saved ? saved === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  try { if (localStorage.getItem("sockit-crt") === "on") document.documentElement.dataset.crt = "on"; } catch (e) { /* storage blocked */ }
})();
