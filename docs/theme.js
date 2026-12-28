(function () {
  var root = document.documentElement;
  var saved = null;
  try { saved = localStorage.getItem("ts-theme"); } catch (e) {}
  root.setAttribute("data-theme", saved === "light" ? "light" : "dark");

  function syncBtn(btn) {
    if (!btn) return;
    btn.textContent = root.getAttribute("data-theme") === "light" ? "Dark" : "Light";
    btn.setAttribute("aria-label", root.getAttribute("data-theme") === "light" ? "Switch to dark theme" : "Switch to light theme");
  }

  function mount() {
    var nav = document.querySelector("nav.top");
    if (!nav || nav.querySelector(".ts-theme-btn")) return;
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "ts-theme-btn";
    syncBtn(btn);
    btn.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("ts-theme", next); } catch (e) {}
      syncBtn(btn);
    });
    nav.appendChild(btn);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount);
  else mount();
})();
