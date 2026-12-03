// Applies the saved theme before first paint to avoid a light/dark flash.
(function () {
  var dark = true;
  try {
    var t = localStorage.getItem("bib.theme") || "system";
    dark = t === "dark" || (t === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  } catch (e) {}
  document.documentElement.classList.toggle("dark", dark);
})();
