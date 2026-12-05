// Small progressive enhancements. Every feature works without JavaScript.
(function () {
  "use strict";

  // Confirm destructive or irreversible actions.
  document.addEventListener("submit", function (e) {
    var msg = e.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  // Forms that download a file and change the page's data (Hydra's
  // "download and remove") reload the page a moment after submitting.
  document.addEventListener("submit", function (e) {
    var f = e.target;
    if (e.defaultPrevented) return;
    var act = f.querySelector("[data-bulk-action]");
    if (f.hasAttribute("data-reload-after") || (f.hasAttribute("data-bulk-noun") && act && act.value === "download")) {
      setTimeout(function () { location.reload(); }, 2500);
    }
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
  // data-refresh="10" waits that many seconds (default 3).
  var refreshEl = document.querySelector("[data-refresh]");
  if (refreshEl) {
    var secs = parseInt(refreshEl.getAttribute("data-refresh"), 10) || 3;
    var tryReload = function () {
      if (document.querySelector("textarea:focus, input:focus, select:focus") || hasTyped() || document.querySelector("input[name=ids]:checked")) {
        setTimeout(tryReload, secs * 1000);
        return;
      }
      location.reload();
    };
    setTimeout(tryReload, secs * 1000);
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

  // Bulk actions on the case list: show the field for the chosen action and
  // keep the selected count and confirmation text current.
  var bulk = document.querySelector("form[data-bulk]");
  if (bulk) {
    var boxes = function () { return document.querySelectorAll('input[name=ids][form="bulk"]'); };
    var actionSel = bulk.querySelector("[data-bulk-action]");
    var all = document.querySelector("[data-bulk-all]");
    var labels = { assign: "Assign", tag: "Tag", group: "Move", status: "Change the status of", close: "Close",
      download: "Download and remove", link: "Add to the case", retry: "Retry", dismiss: "Dismiss",
      "delete": "Move to the recycle bin:", merge: "Merge into the named case:",
      add: "Add to the case", claim: "Claim", junk: "Move to Junk:", notjunk: "Move to the review list:" };
    var noun = bulk.getAttribute("data-bulk-noun") || "case";
    var sync = function () {
      var n = 0;
      boxes().forEach(function (b) { if (b.checked) n++; });
      bulk.querySelector("[data-bulk-count]").textContent = n;
      bulk.classList.toggle("active", n > 0);
      var act = actionSel.value;
      bulk.querySelectorAll("[data-for]").forEach(function (el) { el.hidden = el.getAttribute("data-for") !== act; });
      bulk.querySelector("button").disabled = n === 0 || !act;
      bulk.setAttribute("data-confirm", (labels[act] || "Change") + " " + n + " " + noun + (n === 1 ? "" : "s") + "?");
      if (all) all.checked = n > 0 && n === boxes().length;
    };
    document.addEventListener("change", function (e) {
      if (e.target === all) boxes().forEach(function (b) { b.checked = all.checked; });
      if (e.target === all || e.target.name === "ids" || e.target === actionSel) sync();
    });
    sync();
  }

  // New case form: warn while typing if the target is already in a case.
  var dup = document.querySelector("input[data-dupcheck]");
  if (dup) {
    var hint = document.createElement("div");
    hint.className = "dup-hint"; hint.hidden = true; hint.setAttribute("role", "status");
    dup.parentNode.appendChild(hint);
    var dupTimer = null;
    var check = function () {
      var kindEl = dup.form.querySelector("input[name=kind]:checked");
      var v = dup.value.trim();
      if (!v || !kindEl || kindEl.value === "complaint") { hint.hidden = true; return; }
      fetch("/cases/check?kind=" + encodeURIComponent(kindEl.value) + "&target=" + encodeURIComponent(v), { credentials: "same-origin" })
        .then(function (r) { return r.ok ? r.json() : { matches: [] }; })
        .then(function (d) {
          hint.textContent = "";
          if (!d.matches || !d.matches.length) { hint.hidden = true; return; }
          var b = document.createElement("b");
          b.textContent = "Already in " + d.matches.length + " case" + (d.matches.length > 1 ? "s" : "") + ": ";
          hint.appendChild(b);
          d.matches.slice(0, 5).forEach(function (m, i) {
            if (i) hint.appendChild(document.createTextNode(" · "));
            var a = document.createElement("a");
            a.href = "/cases/" + m.Ref; a.target = "_blank"; a.rel = "noopener";
            a.textContent = m.Ref + " " + m.Title;
            hint.appendChild(a);
            hint.appendChild(document.createTextNode(" (" + m.Why.toLowerCase() + ", " + m.Status + ")"));
          });
          hint.hidden = false;
        }).catch(function () {});
    };
    var later = function () { clearTimeout(dupTimer); dupTimer = setTimeout(check, 500); };
    dup.addEventListener("input", later);
    dup.form.addEventListener("change", function (e) { if (e.target.name === "kind") later(); });
    if (dup.value) later();
  }

  // "/" focuses search.
  document.addEventListener("keydown", function (e) {
    if (e.key === "/" && !e.target.closest("input, textarea, select")) {
      var s = document.querySelector(".search input");
      if (s) { e.preventDefault(); s.focus(); }
    }
  });
})();

// Mail review: keyboard shortcuts. J/K move through the list; C, A and D
// jump to the create, add-to-case and dismiss fields; X and M press the
// junk and claim buttons. Ignored while typing in a field.
(function () {
  var root = document.querySelector("[data-review]");
  if (!root) return;
  document.addEventListener("keydown", function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    var k = e.key.toLowerCase();
    if (k === "j" && root.dataset.next) { location.href = root.dataset.next; return; }
    if (k === "k" && root.dataset.prev) { location.href = root.dataset.prev; return; }
    var b = root.querySelector('[data-key="' + k + '"]');
    if (!b) return;
    e.preventDefault();
    if (b.dataset.focus) {
      var f = document.querySelector(b.dataset.focus);
      if (f) { f.scrollIntoView({ block: "center" }); f.focus(); if (f.select) f.select(); }
    } else {
      b.click();
    }
  });
  root.querySelectorAll("[data-focus]").forEach(function (b) {
    b.addEventListener("click", function () {
      var f = document.querySelector(b.dataset.focus);
      if (f) { f.scrollIntoView({ block: "center" }); f.focus(); }
    });
  });
})();

// Case page: pick a reporter reply, copy it, and save it as a draft so a sent
// copy can be found in Sent Items.
(function () {
  var box = document.querySelector("[data-replies]");
  if (!box) return;
  var pick = box.querySelector("[data-reply-pick]");
  if (pick) pick.addEventListener("change", function () {
    box.querySelectorAll("[data-reply]").forEach(function (p) { p.hidden = p.dataset.reply !== pick.value; });
  });
  box.querySelectorAll("[data-copy-reply]").forEach(function (b) {
    b.addEventListener("click", function () {
      var pane = b.closest("[data-reply]");
      var text = pane.querySelector("[data-copy-text]").textContent;
      var done = function () { var n = pane.querySelector("[data-copied]"); if (n) n.hidden = false; };
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, done); else done();
      var form = b.closest("form");
      fetch(form.action, { method: "POST", body: new FormData(form), headers: { "X-Requested-With": "fetch" }, credentials: "same-origin" }).catch(function () {});
    });
  });
})();

// Selects marked data-autosubmit save as soon as they change; open header
// editors close when another opens.
(function () {
  document.querySelectorAll("select[data-autosubmit]").forEach(function (s) {
    s.addEventListener("change", function () { s.form.submit(); });
  });
  var eds = document.querySelectorAll("details.hed");
  eds.forEach(function (d) {
    d.addEventListener("toggle", function () {
      if (d.open) eds.forEach(function (o) { if (o !== d) o.open = false; });
    });
  });
  document.addEventListener("click", function (e) {
    eds.forEach(function (d) { if (d.open && !d.contains(e.target)) d.open = false; });
  });
})();

// Case list keys: J/K move, X tick, Enter or O open, A assign to me,
// S snooze, C close. Ignored while typing.
(function () {
  var rows = Array.prototype.slice.call(document.querySelectorAll("tr[data-row]"));
  if (!rows.length) return;
  var i = -1;
  function focus(n) {
    if (n < 0 || n >= rows.length) return;
    if (i >= 0) rows[i].classList.remove("kfocus");
    i = n;
    rows[i].classList.add("kfocus");
    rows[i].scrollIntoView({ block: "nearest" });
  }
  document.addEventListener("keydown", function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    var k = e.key.toLowerCase();
    if (k === "j") { focus(i + 1); e.preventDefault(); return; }
    if (k === "k") { focus(i < 0 ? 0 : i - 1); e.preventDefault(); return; }
    if (i < 0) return;
    var row = rows[i];
    if (k === "x") { var cb = row.querySelector('input[type=checkbox]'); if (cb) { cb.click(); } e.preventDefault(); }
    else if (k === "enter" || k === "o") { location.href = row.dataset.href; }
    else if (k === "a") { var b = row.querySelector('[data-act="a"]'); if (b) b.click(); }
    else if (k === "s" || k === "c") {
      var d = row.querySelector('details[data-act="' + k + '"]');
      if (d) { d.open = true; var f = d.querySelector("button, input, select"); if (f) f.focus(); e.preventDefault(); }
    }
  });
})();

// Desktop alerts: while a Watchpost tab is open, ask once a minute what's
// new and let the browser show it as a desktop notification. The tab title
// shows how many emails wait in Mail review.
(function () {
  var body = document.body;
  var baseTitle = document.title;
  function setTitle(n) { document.title = (n > 0 ? "(" + n + ") " : "") + baseTitle; }
  if (body.dataset.waiting) setTitle(parseInt(body.dataset.waiting, 10) || 0);

  var status = document.querySelector("[data-alert-status]");
  function say(msg) { if (status) status.textContent = msg; }
  function canNotify() { return "Notification" in window; }
  function ask(then) {
    if (!canNotify()) { say("This browser can't show desktop notifications."); return; }
    if (Notification.permission === "granted") { then && then(); return; }
    if (Notification.permission === "denied") { say("Notifications are blocked for this site; allow them in the browser's site settings."); return; }
    Notification.requestPermission().then(function (p) { if (p === "granted") { then && then(); } else { say("Notifications weren't allowed."); } });
  }
  function show(it) {
    try {
      var n = new Notification(it.title, { body: it.body, tag: it.tag, icon: "/static/logo.svg" });
      n.onclick = function () { window.focus(); location.href = it.url; n.close(); };
    } catch (e) {}
  }
  var toggle = document.querySelector("[data-alert-toggle]");
  if (toggle) toggle.addEventListener("change", function () { if (toggle.checked) ask(function () { say("Notifications are allowed in this browser."); }); });
  var test = document.querySelector("[data-alert-test]");
  if (test) test.addEventListener("click", function () {
    ask(function () { show({ title: "Watchpost test alert", body: "Alerts work in this browser.", tag: "wp-test", url: "/account#alerts" }); say("Sent. If nothing appeared, check your desktop's notification settings."); });
  });

  if (!body.hasAttribute("data-alerts")) return;
  var since = parseInt(body.dataset.alertSince, 10) || 0;
  var key = "wp-alert-since";
  try { var stored = parseInt(localStorage.getItem(key), 10); if (stored > since) since = stored; } catch (e) {}
  var t = Math.floor(Date.now() / 1000);
  function poll() {
    fetch("/alerts/poll?since=" + since + "&t=" + t, { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (!d) return;
        setTitle(d.waiting);
        // Another open tab may already have shown these.
        try { var s = parseInt(localStorage.getItem(key), 10); if (s >= d.since && s > since) { since = s; t = d.t; return; } } catch (e) {}
        since = d.since; t = d.t;
        try { localStorage.setItem(key, String(since)); } catch (e) {}
        if (canNotify() && Notification.permission === "granted") (d.items || []).forEach(show);
      })
      .catch(function () {});
  }
  setInterval(poll, 60000);
})();
