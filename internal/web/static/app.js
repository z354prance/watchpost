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

  // Draft autosave for long text boxes: <textarea data-draft="key">.
  // Drafts are kept on the server for 7 days, per person, and offered back if the box is reopened.
  document.querySelectorAll("textarea[data-draft]").forEach(function (ta) {
    var key = ta.getAttribute("data-draft");
    var form = ta.form;
    var tokenEl = form && form.querySelector("input[name=csrf]");
    if (!tokenEl) return;
    var token = tokenEl.value, timer = null, last = ta.value;
    function send(body, beacon) {
      var data = new URLSearchParams({ key: key, body: body, csrf: token });
      if (beacon && navigator.sendBeacon) { navigator.sendBeacon("/drafts", data); return; }
      fetch("/drafts", { method: "POST", body: data, credentials: "same-origin", headers: { "X-CSRF-Token": token } }).catch(function () {});
    }
    fetch("/drafts?key=" + encodeURIComponent(key), { credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : {}; })
      .then(function (d) {
        if (!d.body || d.body === ta.value || ta.value !== ta.defaultValue) return;
        var bar = document.createElement("div");
        bar.className = "draft-offer";
        bar.textContent = "Unsaved draft from " + d.saved + ". ";
        var use = document.createElement("button");
        use.type = "button"; use.className = "btn sm"; use.textContent = "Restore draft";
        var drop = document.createElement("button");
        drop.type = "button"; drop.className = "linkbtn tiny"; drop.textContent = "Discard";
        use.onclick = function () { ta.value = d.body; last = d.body; bar.remove(); ta.focus(); };
        drop.onclick = function () { send(""); bar.remove(); };
        bar.appendChild(use); bar.appendChild(drop);
        ta.parentNode.insertBefore(bar, ta);
      }).catch(function () {});
    ta.addEventListener("input", function () {
      clearTimeout(timer);
      timer = setTimeout(function () { if (ta.value !== last) { last = ta.value; send(ta.value); } }, 1500);
    });
    form.addEventListener("submit", function (e) {
      // Wait until the confirm handler (on document) has had its say.
      setTimeout(function () { if (!e.defaultPrevented) { clearTimeout(timer); send("", true); } }, 0);
    });
  });

  // Live case activity: new notes appear in place; other people's changes
  // show a small bar with a reload button. Polls only while the tab is visible.
  var live = document.getElementById("live");
  if (live) {
    var since = { event: live.getAttribute("data-event"), note: live.getAttribute("data-note") };
    var pending = 0, stopped = false, timer = null;
    var bar = document.createElement("div");
    bar.className = "live-bar"; bar.hidden = true; bar.setAttribute("role", "status");
    var msg = document.createElement("span");
    var reload = document.createElement("button");
    reload.type = "button"; reload.className = "btn sm primary"; reload.textContent = "Reload";
    reload.onclick = function () { location.reload(); };
    var close = document.createElement("button");
    close.type = "button"; close.className = "linkbtn tiny"; close.textContent = "Dismiss";
    close.onclick = function () { bar.hidden = true; pending = 0; };
    bar.appendChild(msg); bar.appendChild(reload); bar.appendChild(close);
    document.body.appendChild(bar);
    var poll = function () {
      clearTimeout(timer);
      if (stopped) return;
      if (document.hidden) { timer = setTimeout(poll, 15000); return; }
      fetch(live.getAttribute("data-url") + "?event=" + since.event + "&note=" + since.note, { credentials: "same-origin" })
        .then(function (r) { if (!r.ok) { stopped = true; throw 0; } return r.json(); })
        .then(function (d) {
          since.event = d.event; since.note = d.note;
          var feed = document.querySelector(".feed");
          if (d.notes && feed) {
            var empty = feed.querySelector(".empty");
            if (empty) empty.remove();
            var tmp = document.createElement("div");
            tmp.innerHTML = d.notes;
            while (tmp.firstElementChild) {
              var el = tmp.firstElementChild;
              if (!feed.querySelector('[data-note-id="' + el.getAttribute("data-note-id") + '"]')) {
                el.classList.add("fresh");
                feed.appendChild(el);
              } else { el.remove(); }
            }
          }
          if (d.updates && d.updates.length) {
            pending += d.updates.length;
            var last = d.updates[d.updates.length - 1];
            msg.textContent = last.who + ": " + last.action + " (" + last.at + ")" + (pending > 1 ? " and " + (pending - 1) + " more" : "") + ". ";
            bar.hidden = false;
          }
        })
        .catch(function () {})
        .then(function () { if (!stopped) timer = setTimeout(poll, 15000); });
    };
    timer = setTimeout(poll, 15000);
    document.addEventListener("visibilitychange", function () { if (!document.hidden) poll(); });
  }

  // "/" focuses search.
  document.addEventListener("keydown", function (e) {
    if (e.key === "/" && !e.target.closest("input, textarea, select")) {
      var s = document.querySelector(".search input");
      if (s) { e.preventDefault(); s.focus(); }
    }
  });
})();
