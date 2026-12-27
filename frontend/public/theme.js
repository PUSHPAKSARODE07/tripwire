// Runs before the first paint so the page does not flash the wrong theme.
(function () {
  var saved = null;
  try {
    saved = localStorage.getItem("tripwire.theme");
  } catch {
    /* storage can be unavailable in private windows */
  }
  var dark = saved ? saved === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "dark" : "light";
})();
