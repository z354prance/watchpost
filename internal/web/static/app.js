// Small progressive enhancements. Every feature works without JavaScript.
(function () {
  "use strict";

  // Confirm destructive or irreversible actions.
  document.addEventListener("submit", function (e) {
    var msg = e.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  // Copy buttons: <button data-copy="#id"> or data-copy-text="...".
  document.addEventListener("click", function (e) {
    var b = e.target.closest("[data-copy],[data-copy-text]");
    if (!b) return;
    var text = b.getAttribute("data-copy-text");
    if (text === null) {
      var el = document.querySelector(b.getAttribute("data-copy"));
      text = el ? (el.value !== undefined ? el.value : el.textContent) : "";
    }
    if (navigator.clipboard) {
      navigator.clipboard.writeText(text).then(function () {
        var old = b.textContent;
        b.textContent = "Copied";
        setTimeout(function () { b.textContent = old; }, 1200);
      });
    }
  });

  // Refresh while lookups are running.
  if (document.querySelector("[data-refresh]")) {
    setTimeout(function () {
      if (!document.querySelector("textarea:focus, input:focus") && !hasTyped()) location.reload();
    }, 3000);
  }
  function hasTyped() {
    var fields = document.querySelectorAll("textarea, input[type=text]");
    for (var i = 0; i < fields.length; i++) if (fields[i].value !== fields[i].defaultValue) return true;
    return false;
  }

  // Warn before leaving a page with unsaved typing.
  var dirty = false;
  document.addEventListener("input", function (e) { if (e.target.closest("form[data-guard]")) dirty = true; });
  document.addEventListener("submit", function () { dirty = false; });
  window.addEventListener("beforeunload", function (e) { if (dirty) { e.preventDefault(); e.returnValue = ""; } });

  // Keep "starting up" pages fresh.
  if (document.querySelector("[data-retry]")) setTimeout(function () { location.reload(); }, 8000);

  // Show local times on hover alongside the team time zone.
  document.querySelectorAll("time[datetime]").forEach(function (t) {
    var d = new Date(t.getAttribute("datetime"));
    if (!isNaN(d)) t.title = d.toLocaleString() + " (your time) · " + t.getAttribute("datetime");
  });

  // "/" focuses search.
  document.addEventListener("keydown", function (e) {
    if (e.key === "/" && !e.target.closest("input, textarea, select")) {
      var s = document.querySelector(".search input");
      if (s) { e.preventDefault(); s.focus(); }
    }
  });
})();
