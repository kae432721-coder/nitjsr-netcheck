/* ============================================================
   nitjsr-netcheck — client-side reachability probe engine
   Zero dependencies. Everything runs in the visitor's browser.
   ============================================================ */

(function () {
  "use strict";

  /* ---------- state ---------- */
  var TARGETS = null;        // parsed targets.json
  var results = [];          // [{host, category, note, status, ms}]
  var byHost = Object.create(null);
  var extraHosts = [];       // user hosts queued onto the next full scan
  var running = false;
  var stopRequested = false;
  var activeControllers = new Set();
  var filter = "all";
  var searchTerm = "";
  var lastScanMeta = null;

  var STATUS_RANK = { BLOCKED: 0, TIMEOUT: 1, OK: 2, PENDING: 3 };

  // A hostname in the reserved .invalid TLD. It can never resolve anywhere on
  // the real internet, so it MUST come back BLOCKED. If it comes back OK, some
  // middlebox is answering every request and no other result means anything.
  var CANARY_HOST = "netcheck-canary-should-not-resolve.invalid";
  var intercepted = false;

  // Domains every adblocker kills but a clean connection reaches. If these fail
  // while ordinary sites succeed, the filtering is local, not on the network.
  var ADBLOCK_CANARIES = ["doubleclick.net", "google-analytics.com"];
  var CLEAN_REFERENCE = ["www.google.com", "google.com", "www.cloudflare.com"];
  var adblocked = false;

  // Timing is the only clue the browser leaves about *how* a probe failed.
  // Strictly a hint — never reported as fact.
  function mechanismHint(r) {
    if (!r || r.status === "PENDING") return "";
    if (r.status === "OK") {
      return r.via === "image"
        ? "Reachable, but only via an image request — the no-cors fetch was rejected. "
        + "Typically bot protection in front of the site, not network filtering."
        : "";
    }
    if (r.status === "TIMEOUT") {
      return "No response before the timeout — silently dropped, or simply a very slow path.";
    }
    if (r.ms != null && r.ms < 100) {
      return "Failed almost instantly, so nothing was dialled. Consistent with DNS filtering, "
           + "or a local block (extension, hosts file). Not proof.";
    }
    if (r.ms != null && r.ms < 2500) {
      return "Failed after a connection was attempted. Consistent with a reset mid-handshake "
           + "(SNI/DPI) or an untrusted interception certificate. Not proof.";
    }
    return "Failed late in the connection. Ambiguous — could be the network or the far end.";
  }

  /* ---------- tiny DOM helpers ---------- */
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  var ui = {};
  ["depth", "timeout", "concurrency", "location", "cat-box", "scan", "stop",
   "bar-fill", "progress-text", "custom", "scan-custom", "append-custom",
   "tbody", "search", "copy-md", "dl-json", "toast", "portal-alert",
   "adblock-alert", "scan-all", "single-host", "check-one", "single-out",
   "cmp-file", "cmp-clear", "cmp-name", "cmp-out",
   "n-blocked", "n-timeout", "n-ok", "n-total"].forEach(function (id) {
    ui[id] = $(id);
  });

  /* ---------- host normalization ---------- */
  function normalizeHost(raw) {
    if (raw == null) return null;
    var s = String(raw).trim().toLowerCase();
    if (!s) return null;
    s = s.replace(/^[a-z][a-z0-9+.\-]*:\/\//, "");  // strip scheme
    s = s.replace(/^\/+/, "");
    s = s.replace(/^[^@/]*@/, "");                  // strip user:pass@
    s = s.split(/[/?#]/)[0];                        // strip path/query/hash
    s = s.replace(/\.+$/, "");                      // trailing dot(s)
    if (s.charAt(0) !== "[") s = s.replace(/:\d+$/, ""); // strip port
    if (!s) return null;
    if (!/^[a-z0-9.\-_[\]:]+$/.test(s)) return null;
    if (s.indexOf(".") === -1 && s.indexOf(":") === -1) return null; // need a dot or IPv6
    return s;
  }

  // Supply-chain guard. targets.json is community-editable by PR, and every
  // visitor's browser probes whatever it contains. A private-range host slipped
  // into the list would make every student silently scan their own LAN from
  // inside the network perimeter. Hosts from targets.json are filtered; hosts
  // the user types themselves are not, because that is their own deliberate choice.
  function isPrivateHost(h) {
    if (h === "localhost" || h === "::1" || h === "[::1]") return true;
    if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) return true;
    if (/^169\.254\./.test(h) || /^0\./.test(h)) return true;
    if (/^172\.(1[6-9]|2[0-9]|3[01])\./.test(h)) return true;
    if (/\.(local|internal|lan|home|corp|localdomain|intranet)$/.test(h)) return true;
    return false;
  }

  function parseHostList(text) {
    return String(text || "")
      .split(/[\s,;]+/)
      .map(normalizeHost)
      .filter(Boolean)
      .filter(function (h, i, arr) { return arr.indexOf(h) === i; });
  }

  /* ---------- the probe ---------- */
  /*
     mode:"no-cors" gives us an opaque response we cannot read — which is
     exactly what we want. We only care whether the browser was able to
     complete a connection at all.

       resolves            -> OK
       AbortError          -> TIMEOUT   (no answer in time)
       TypeError / network -> BLOCKED   (DNS sinkhole, RST/DPI, untrusted MITM cert)

     The browser deliberately refuses to tell us which of those it was.
  */
  // Second-opinion probe, used ONLY to overturn a BLOCKED verdict.
  //
  // An <img> request carries Sec-Fetch-Dest: image, where a no-cors fetch() to
  // "/" carries Sec-Fetch-Dest: empty. Bot-protection layers in front of sites
  // like claude.ai and perplexity.ai reject the latter and allow the former, so
  // fetch() alone reports plainly reachable hosts as BLOCKED.
  //
  // The signal is deliberately asymmetric: onload proves the host is reachable,
  // but onerror proves nothing (a 404 on favicon.ico also fires onerror), so
  // this can only ever turn BLOCKED into OK, never the reverse.
  function probeImage(host, timeoutMs) {
    return new Promise(function (resolve) {
      var t0 = performance.now();
      var img = new Image();
      var settled = false;
      function done(ok) {
        if (settled) return;
        settled = true;
        img.onload = img.onerror = null;
        img.src = "";
        resolve({ ok: ok, ms: Math.round(performance.now() - t0) });
      }
      img.onload = function () { done(true); };
      img.onerror = function () { done(false); };   // inconclusive, treated as "no"
      // Capped well below the main timeout: a genuinely unreachable host fails
      // this fast too (same DNS/TCP failure), so the cap only bites on silent
      // drops — and those are TIMEOUT, which never reaches this path. Without a
      // cap, a heavily filtered network would pay a full timeout twice per host.
      setTimeout(function () { done(false); }, Math.min(timeoutMs, 2500));
      img.src = "https://" + host + "/favicon.ico?_nc=" + Date.now();
    });
  }

  function probe(host, timeoutMs) {
    var ctrl = new AbortController();
    activeControllers.add(ctrl);
    var timer = setTimeout(function () { ctrl.abort(); }, timeoutMs);
    var t0 = performance.now();

    // NOTE: do not add redirect:"manual" here. The Fetch spec forbids any
    // redirect mode other than "follow" when mode is "no-cors", and Chrome
    // enforces it by rejecting with a synchronous TypeError before any network
    // activity — which this engine would misread as BLOCKED, for every host, on
    // every network. Verified in-browser: with redirect:"manual" every probe
    // fails in 0ms; without it, reachable hosts resolve opaque in 150-800ms.
    return fetch("https://" + host + "/", {
      mode: "no-cors",
      cache: "no-store",
      credentials: "omit",
      signal: ctrl.signal
    }).then(function () {
      return { status: "OK", ms: Math.round(performance.now() - t0) };
    }).catch(function (err) {
      var ms = Math.round(performance.now() - t0);
      var aborted = (err && err.name === "AbortError") || ctrl.signal.aborted;
      return { status: aborted ? "TIMEOUT" : "BLOCKED", ms: ms };
    }).then(function (r) {
      clearTimeout(timer);
      activeControllers.delete(ctrl);
      return r;
    });
  }

  /* ---------- concurrency pool ---------- */
  function runPool(items, workers, timeoutMs, onDone) {
    var next = 0;
    var finished = 0;
    var total = items.length;

    function pump() {
      if (stopRequested || next >= total) return Promise.resolve();
      var item = items[next++];
      return probe(item.host, timeoutMs).then(function (r) {
        // A BLOCKED verdict fails fast, so a second attempt is cheap. Retry with
        // a *different method* rather than repeating the one that just failed:
        // that catches transient flake and WAF-rejected fetches in one step.
        // TIMEOUT is not retried — it already cost a full wait.
        if (r.status === "BLOCKED" && !stopRequested) {
          return probeImage(item.host, timeoutMs).then(function (img) {
            if (img.ok) return { status: "OK", ms: img.ms, via: "image" };
            return { status: "BLOCKED", ms: r.ms, retried: true };
          });
        }
        return r;
      }).then(function (r) {
        item.status = r.status;
        item.ms = r.ms;
        item.retried = !!r.retried;
        item.via = r.via || "fetch";
        finished++;
        onDone(finished, total);
        return pump();
      });
    }

    var lanes = [];
    for (var i = 0; i < Math.max(1, Math.min(workers, total)); i++) lanes.push(pump());
    return Promise.all(lanes);
  }

  /* ---------- targets.json ---------- */
  function loadTargets() {
    return fetch("targets.json", { cache: "no-store" })
      .then(function (r) {
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function (data) {
        TARGETS = data;
        // Optional extra category, produced by tools/make-tranco-sample.js.
        // Absent by design until someone generates it — a 404 is not an error.
        return fetch("tranco-sample.json", { cache: "no-store" })
          .then(function (r) { return r.ok ? r.json() : null; })
          .catch(function () { return null; })
          .then(function (sample) {
            if (sample && Array.isArray(sample.hosts) && sample.hosts.length) {
              sample.optIn = true;
              TARGETS.categories.push(sample);
            }
            renderCategories();
          });
      })
      .catch(function (e) {
        ui["cat-box"].textContent = "";
        ui["cat-box"].appendChild(
          el("span", "muted", "Could not load targets.json (" + e.message +
             "). You can still use the custom domain tester below.")
        );
      });
  }

  function renderCategories() {
    var box = ui["cat-box"];
    box.textContent = "";
    (TARGETS.categories || []).forEach(function (cat) {
      var label = el("label", "cat" + (cat.optIn ? " cat-optin" : ""));
      var cb = el("input");
      cb.type = "checkbox";
      cb.value = cat.id;
      cb.checked = !cat.optIn;            // opt-in categories start unticked
      if (cat.optIn && cat.method) label.title = cat.method;
      label.appendChild(cb);
      label.appendChild(el("span", null, cat.name));
      label.appendChild(el("span", "n", String((cat.hosts || []).length)));
      cb.addEventListener("change", updateEstimate);
      box.appendChild(label);
    });

    // Label each depth with how many hosts it actually covers.
    var tally = { 1: 0, 2: 0, 3: 0 };
    (TARGETS.categories || []).forEach(function (cat) {
      if (cat.optIn) return;              // counted only when explicitly ticked
      (cat.hosts || []).forEach(function (h) {
        var p = (typeof h === "string") ? 2 : (h.priority || 2);
        for (var d = p; d <= 3; d++) tally[d]++;
      });
    });
    var labels = {
      1: "Quick — priority hosts only",
      2: "Standard — priority + common",
      3: "Full — every host in targets.json"
    };
    Array.prototype.forEach.call(ui.depth.options, function (opt) {
      opt.textContent = labels[opt.value] + "  (" + tally[opt.value] + ")";
    });

    updateEstimate();
  }

  function updateEstimate() {
    if (running) return;
    var n = buildTargetList().length;
    ui["progress-text"].textContent = n + " host" + (n === 1 ? "" : "s") + " selected";
  }

  function selectedCategoryIds() {
    return Array.prototype.slice
      .call(ui["cat-box"].querySelectorAll("input[type=checkbox]"))
      .filter(function (cb) { return cb.checked; })
      .map(function (cb) { return cb.value; });
  }

  function buildTargetList() {
    var depth = parseInt(ui.depth.value, 10) || 3;
    var ids = selectedCategoryIds();
    var out = [];
    var seen = Object.create(null);

    (TARGETS && TARGETS.categories ? TARGETS.categories : []).forEach(function (cat) {
      if (ids.indexOf(cat.id) === -1) return;
      (cat.hosts || []).forEach(function (h) {
        var entry = (typeof h === "string") ? { host: h, priority: 2 } : h;
        var p = entry.priority || 2;
        if (p > depth) return;
        var host = normalizeHost(entry.host);
        if (!host || seen[host]) return;
        if (isPrivateHost(host)) {
          if (window.console) console.warn("netcheck: refusing private/internal target from targets.json: " + host);
          return;
        }
        seen[host] = true;
        out.push({ host: host, category: cat.name, note: entry.note || "", status: "PENDING", ms: null });
      });
    });

    extraHosts.forEach(function (host) {
      if (seen[host]) return;
      seen[host] = true;
      out.push({ host: host, category: "Custom", note: "", status: "PENDING", ms: null });
    });

    return out;
  }

  /* ---------- rendering ---------- */
  var renderQueued = false;
  function scheduleRender() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(function () {
      renderQueued = false;
      renderTable();
      renderStats();
    });
  }

  function sortResults(list) {
    return list.slice().sort(function (a, b) {
      var d = STATUS_RANK[a.status] - STATUS_RANK[b.status];
      if (d !== 0) return d;
      return a.host.localeCompare(b.host);
    });
  }

  function passesFilter(r) {
    if (searchTerm && r.host.indexOf(searchTerm) === -1 &&
        r.category.toLowerCase().indexOf(searchTerm) === -1) return false;
    if (filter === "bad") return r.status === "BLOCKED" || r.status === "TIMEOUT";
    if (filter === "ok") return r.status === "OK";
    return true;
  }

  function renderTable() {
    var tbody = ui.tbody;
    tbody.textContent = "";

    var rows = sortResults(results).filter(passesFilter);
    if (!rows.length) {
      var tr = el("tr", "empty");
      var td = el("td", null, results.length ? "Nothing matches this filter." : "No scan yet. Hit Run scan above.");
      td.colSpan = 4;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    var frag = document.createDocumentFragment();
    rows.forEach(function (r) {
      var tr = el("tr");

      var tdS = el("td");
      var badge = el("span", "badge badge-" + r.status, r.status === "PENDING" ? "…" : r.status);
      var hint = mechanismHint(r);
      if (hint) badge.title = hint + (r.retried ? " (confirmed on a second attempt)" : "");
      tdS.appendChild(badge);
      tr.appendChild(tdS);

      var tdH = el("td", "td-host");
      tdH.appendChild(document.createTextNode(r.host));
      if (r.via === "image") tdH.appendChild(el("span", "td-note", "reachable via image probe — fetch was rejected"));
      else if (r.note) tdH.appendChild(el("span", "td-note", r.note));
      tr.appendChild(tdH);

      tr.appendChild(el("td", "td-cat", r.category));
      tr.appendChild(el("td", "td-ms", r.ms == null ? "—" : r.ms + " ms"));

      frag.appendChild(tr);
    });
    tbody.appendChild(frag);
  }

  function counts() {
    var c = { OK: 0, TIMEOUT: 0, BLOCKED: 0, PENDING: 0 };
    results.forEach(function (r) { c[r.status]++; });
    return c;
  }

  function renderStats() {
    var c = counts();
    ui["n-blocked"].textContent = c.BLOCKED;
    ui["n-timeout"].textContent = c.TIMEOUT;
    ui["n-ok"].textContent = c.OK;
    ui["n-total"].textContent = results.length;
  }

  function setProgress(done, total) {
    var pct = total ? Math.round((done / total) * 100) : 0;
    ui["bar-fill"].style.width = pct + "%";
    ui["progress-text"].textContent = total ? done + " / " + total + "  (" + pct + "%)" : "idle";
  }

  function toast(msg, isError) {
    ui.toast.textContent = msg;
    ui.toast.style.color = isError ? "var(--blocked)" : "var(--ok)";
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { ui.toast.textContent = ""; }, 3200);
  }

  /* ---------- scan orchestration ---------- */
  function startScan(list, label) {
    if (running) return;
    if (!list.length) { toast("Nothing to scan — pick a category or enter a domain.", true); return; }

    running = true;
    stopRequested = false;
    results = list;
    byHost = Object.create(null);
    results.forEach(function (r) { byHost[r.host] = r; });

    var timeoutMs = clampInt(ui.timeout.value, 1000, 20000, 5000);
    var workers = clampInt(ui.concurrency.value, 1, 16, 7);

    intercepted = false;
    adblocked = false;
    ui["portal-alert"].hidden = true;
    ui["adblock-alert"].hidden = true;

    ui.scan.disabled = true;
    ui["scan-all"].disabled = true;
    ui["scan-custom"].disabled = true;
    ui.stop.disabled = false;
    ui["copy-md"].disabled = true;
    ui["dl-json"].disabled = true;

    var startedAt = new Date();
    setProgress(0, results.length);
    scheduleRender();

    runPool(results, workers, timeoutMs, function (done, total) {
      setProgress(done, total);
      scheduleRender();
    }).then(function () {
      running = false;
      ui.scan.disabled = false;
      ui["scan-all"].disabled = false;
      ui["scan-custom"].disabled = false;
      ui.stop.disabled = true;
      ui["copy-md"].disabled = false;
      ui["dl-json"].disabled = false;

      checkCanary();

      lastScanMeta = {
        mode: label,
        intercepted: intercepted,
        adblockerDetected: adblocked,
        startedAt: startedAt.toISOString(),
        finishedAt: new Date().toISOString(),
        timeoutMs: timeoutMs,
        concurrency: workers,
        location: ui.location.value.trim(),
        stopped: stopRequested
      };

      scheduleRender();
      renderCompare();
      ui["progress-text"].textContent = stopRequested
        ? "stopped — " + counts().PENDING + " not tested"
        : "done";
    });
  }

  function clampInt(v, lo, hi, dflt) {
    var n = parseInt(v, 10);
    if (isNaN(n)) return dflt;
    return Math.min(hi, Math.max(lo, n));
  }

  function checkCanary() {
    var c = byHost[CANARY_HOST];
    intercepted = !!(c && c.status === "OK");
    ui["portal-alert"].hidden = !intercepted;

    // Adblocker check: tracker canaries down while plain sites are up.
    var tested = ADBLOCK_CANARIES.filter(function (h) {
      return byHost[h] && byHost[h].status !== "PENDING";
    });
    var canaryDown = tested.filter(function (h) { return byHost[h].status !== "OK"; });
    var referenceUp = CLEAN_REFERENCE.some(function (h) {
      return byHost[h] && byHost[h].status === "OK";
    });
    adblocked = tested.length > 0 && canaryDown.length === tested.length && referenceUp;
    ui["adblock-alert"].hidden = !adblocked;

    return intercepted;
  }

  /* ---------- exports ---------- */
  function mdEscape(s) { return String(s).replace(/\|/g, "\\|"); }

  function buildMarkdown() {
    var c = counts();
    var meta = lastScanMeta || {};
    var loc = (meta.location || ui.location.value.trim() || "unspecified");
    var ts = (meta.finishedAt || new Date().toISOString()).replace("T", " ").replace(/\.\d+Z$/, " UTC");

    var lines = [];
    lines.push("## NIT JSR NetCheck report");
    lines.push("");
    lines.push("- **Location:** " + loc);
    lines.push("- **Timestamp:** " + ts);
    lines.push("- **Scan:** " + (meta.mode || "custom") +
               " · timeout " + (meta.timeoutMs || "—") + "ms" +
               " · concurrency " + (meta.concurrency || "—"));
    lines.push("- **Summary:** " + c.BLOCKED + " blocked · " + c.TIMEOUT + " timeout · " +
               c.OK + " reachable · " + results.length + " tested");
    if (c.PENDING) lines.push("- **Note:** scan stopped early; " + c.PENDING + " host(s) untested.");
    if (intercepted) {
      lines.push("");
      lines.push("> ⚠️ **These results are unreliable.** The `.invalid` canary host resolved, "
               + "so a captive portal or transparent proxy was answering every request. "
               + "Treat every `OK` below as unverified.");
    }
    if (adblocked) {
      lines.push("");
      lines.push("> ⚠️ **An adblocker was running during this scan.** Tracker canary domains failed "
               + "while ordinary sites succeeded, so some `BLOCKED` results below are local "
               + "extension filtering rather than network filtering.");
    }
    var d = diffAgainstBaseline();
    if (d) {
      lines.push("");
      lines.push("### Compared against a reference scan");
      lines.push("");
      lines.push("Reference: `" + mdEscape(baseline.name) + "`"
                 + (baseline.meta && baseline.meta.location ? " (" + mdEscape(baseline.meta.location) + ")" : ""));
      lines.push("");
      lines.push("**" + d.tally.blockedHere + " host(s) reachable on the reference network but failing here.** "
                 + "These are the ones this network is filtering. "
                 + d.tally.failsBoth + " failed on both networks and are therefore *not* attributable to this network.");
      if (d.rows.length) {
        lines.push("");
        lines.push("| Here | Host | Category |");
        lines.push("|---|---|---|");
        d.rows.forEach(function (r) {
          lines.push("| `" + r.here + "` | `" + mdEscape(r.host) + "` | " + mdEscape(r.category) + " |");
        });
      }
    }

    lines.push("");
    lines.push("### All results");
    lines.push("");
    lines.push("| Status | Host | Category | Latency |");
    lines.push("|---|---|---|---|");

    sortResults(results).forEach(function (r) {
      if (r.status === "PENDING") return;
      lines.push("| `" + r.status + "` | `" + mdEscape(r.host) + "` | " +
                 mdEscape(r.category) + " | " + (r.ms == null ? "—" : r.ms + " ms") + " |");
    });

    lines.push("");
    lines.push("<sub>Generated client-side by nitjsr-netcheck. `BLOCKED` means the browser could not complete the connection — it cannot distinguish DNS filtering, an SNI/DPI reset, an untrusted interception certificate, or a local adblocker.</sub>");
    return lines.join("\n");
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      ok ? resolve() : reject(new Error("copy failed"));
    });
  }

  function buildJSON() {
    var c = counts();
    return JSON.stringify({
      tool: "nitjsr-netcheck",
      schemaVersion: 1,
      meta: lastScanMeta || { location: ui.location.value.trim() },
      summary: { blocked: c.BLOCKED, timeout: c.TIMEOUT, ok: c.OK, untested: c.PENDING, total: results.length },
      interceptionDetected: intercepted,
      adblockerDetected: adblocked,
      results: sortResults(results).map(function (r) {
        return { host: r.host, category: r.category, status: r.status,
                 latencyMs: r.ms, method: r.via || "fetch" };
      })
    }, null, 2);
  }

  function downloadJSON() {
    var blob = new Blob([buildJSON()], { type: "application/json" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    var stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
    a.href = url;
    a.download = "netcheck-" + stamp + ".json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  /* ---------- events ---------- */
  ui.scan.addEventListener("click", function () {
    startScan(buildTargetList(), "depth " + ui.depth.value);
  });

  ui["scan-custom"].addEventListener("click", function () {
    var hosts = parseHostList(ui.custom.value);
    if (!hosts.length) { toast("No valid hostnames found.", true); return; }
    startScan(hosts.map(function (h) {
      return { host: h, category: "Custom", note: "", status: "PENDING", ms: null };
    }), "custom");
  });

  ui["append-custom"].addEventListener("click", function () {
    var hosts = parseHostList(ui.custom.value);
    if (!hosts.length) { toast("No valid hostnames found.", true); return; }
    hosts.forEach(function (h) { if (extraHosts.indexOf(h) === -1) extraHosts.push(h); });
    updateEstimate();
    toast(extraHosts.length + " custom host(s) queued for the next full scan.");
  });

  ui["scan-all"].addEventListener("click", function () {
    if (running) return;
    ui["cat-box"].querySelectorAll("input[type=checkbox]").forEach(function (cb) { cb.checked = true; });
    ui.depth.value = "3";
    updateEstimate();
    startScan(buildTargetList(), "full sweep");
  });

  // ── single-host instant check (independent of the main results table) ──
  var singleBusy = false;
  function checkSingle() {
    if (singleBusy) return;
    var host = normalizeHost(ui["single-host"].value);
    if (!host) {
      ui["single-out"].textContent = "";
      ui["single-out"].appendChild(el("span", "muted", "That doesn't look like a hostname."));
      return;
    }
    singleBusy = true;
    ui["check-one"].disabled = true;
    ui["single-out"].textContent = "";
    ui["single-out"].appendChild(el("span", "badge badge-PENDING", "…"));
    ui["single-out"].appendChild(document.createTextNode(" probing " + host + " …"));

    var timeoutMs = clampInt(ui.timeout.value, 1000, 20000, 5000);
    probe(host, timeoutMs).then(function (r) {
      if (r.status === "BLOCKED") {
        return probeImage(host, timeoutMs).then(function (img) {
          return img.ok ? { status: "OK", ms: img.ms, via: "image" }
                        : { status: "BLOCKED", ms: r.ms, retried: true };
        });
      }
      return r;
    }).then(function (r) {
      var out = ui["single-out"];
      out.textContent = "";
      out.appendChild(el("span", "badge badge-" + r.status, r.status));
      out.appendChild(el("span", "mono", host));
      out.appendChild(document.createTextNode(
        "  ·  " + r.ms + " ms"
        + (r.via === "image" ? "  ·  via image probe" : "")
        + (r.retried ? "  ·  confirmed by two methods" : "")));
      var hint = mechanismHint(r);
      if (hint) out.appendChild(el("span", "hintline", hint));
      singleBusy = false;
      ui["check-one"].disabled = false;
    });
  }

  ui["check-one"].addEventListener("click", checkSingle);
  ui["single-host"].addEventListener("keydown", function (e) {
    if (e.key === "Enter") { e.preventDefault(); checkSingle(); }
  });

  ui.stop.addEventListener("click", function () {
    stopRequested = true;
    activeControllers.forEach(function (c) { try { c.abort(); } catch (e) {} });
    ui.stop.disabled = true;
  });

  document.querySelectorAll(".chip[data-filter]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll(".chip[data-filter]").forEach(function (b) {
        b.classList.toggle("is-active", b === btn);
      });
      filter = btn.getAttribute("data-filter");
      scheduleRender();
    });
  });

  ui.search.addEventListener("input", function () {
    searchTerm = ui.search.value.trim().toLowerCase();
    scheduleRender();
  });

  document.querySelectorAll("[data-cats]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var on = btn.getAttribute("data-cats") === "all";
      ui["cat-box"].querySelectorAll("input[type=checkbox]").forEach(function (cb) { cb.checked = on; });
      updateEstimate();
    });
  });

  ui.depth.addEventListener("change", updateEstimate);

  ui["copy-md"].addEventListener("click", function () {
    copyText(buildMarkdown())
      .then(function () { toast("Markdown report copied."); })
      .catch(function () { toast("Clipboard blocked — use Download JSON instead.", true); });
  });

  ui["dl-json"].addEventListener("click", downloadJSON);

  window.addEventListener("beforeunload", function (e) {
    if (running) { e.preventDefault(); e.returnValue = ""; }
  });

  /* ---------- compare against a reference scan ---------- */
  var baseline = null;   // { name, byHost: {host: status}, meta }

  function diffAgainstBaseline() {
    if (!baseline || !results.length) return null;
    var rows = [];
    var tally = { blockedHere: 0, failsBoth: 0, okBoth: 0, fixedHere: 0, onlyHere: 0 };

    results.forEach(function (r) {
      if (r.status === "PENDING") return;
      if (r.host === CANARY_HOST) return;          // canary is meant to fail everywhere
      var ref = baseline.byHost[r.host];
      if (!ref || ref === "PENDING") { tally.onlyHere++; return; }
      var hereOk = r.status === "OK";
      var refOk = ref === "OK";
      if (refOk && !hereOk) {
        tally.blockedHere++;
        rows.push({ host: r.host, category: r.category, here: r.status, ref: ref, ms: r.ms });
      } else if (!refOk && !hereOk) { tally.failsBoth++; }
      else if (!refOk && hereOk) { tally.fixedHere++; }
      else { tally.okBoth++; }
    });

    rows.sort(function (a, b) { return a.host.localeCompare(b.host); });
    return { rows: rows, tally: tally };
  }

  function renderCompare() {
    var out = ui["cmp-out"];
    out.textContent = "";
    if (!baseline) return;

    if (!results.length || counts().PENDING === results.length) {
      out.appendChild(el("div", "cmp-headline",
        "Reference loaded (" + Object.keys(baseline.byHost).length +
        " hosts). Run a scan on this network to see the difference."));
      return;
    }

    var d = diffAgainstBaseline();
    var n = d.tally.blockedHere;

    var head = el("div", "cmp-headline " + (n ? "cmp-hit" : "cmp-clear-result"));
    var b = el("b", null, String(n));
    head.appendChild(b);
    head.appendChild(document.createTextNode(
      n === 0
        ? "  hosts reachable on the reference network also work here. Nothing in this scan is uniquely blocked by this network."
        : (n === 1 ? "  host works on the reference network but fails here."
                   : "  hosts work on the reference network but fail here.")
        + " That is the set this network is filtering."));
    out.appendChild(head);

    var tally = el("div", "cmp-tally mono");
    [["fails on both", d.tally.failsBoth, "not this network — site down, adblocker, or geo-filtered"],
     ["fine on both", d.tally.okBoth, ""],
     ["works here, not on reference", d.tally.fixedHere, ""],
     ["not in reference", d.tally.onlyHere, ""]].forEach(function (p) {
      var s = el("span", "stat");
      s.appendChild(document.createTextNode(p[0].toUpperCase() + " "));
      s.appendChild(el("b", null, String(p[1])));
      if (p[2]) s.title = p[2];
      tally.appendChild(s);
    });
    out.appendChild(tally);

    if (!d.rows.length) return;

    var wrap = el("div", "table-wrap");
    var table = el("table", "results");
    var thead = el("thead");
    var htr = el("tr");
    ["Here", "Host", "Category", "On reference"].forEach(function (h) {
      htr.appendChild(el("th", null, h));
    });
    thead.appendChild(htr);
    table.appendChild(thead);

    var tb = el("tbody");
    d.rows.forEach(function (r) {
      var tr = el("tr");
      var t1 = el("td");
      t1.appendChild(el("span", "badge badge-" + r.here, r.here));
      tr.appendChild(t1);
      tr.appendChild(el("td", "td-host", r.host));
      tr.appendChild(el("td", "td-cat", r.category));
      var t4 = el("td");
      t4.appendChild(el("span", "badge badge-OK", "OK"));
      tr.appendChild(t4);
      tb.appendChild(tr);
    });
    table.appendChild(tb);
    wrap.appendChild(table);
    out.appendChild(wrap);
  }

  ui["cmp-file"].addEventListener("change", function (e) {
    var file = e.target.files && e.target.files[0];
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      var data;
      try { data = JSON.parse(reader.result); }
      catch (err) { toast("That file isn't valid JSON.", true); return; }
      if (!data || !Array.isArray(data.results)) {
        toast("Not a NetCheck report — expected a \"results\" array.", true);
        return;
      }
      var map = Object.create(null);
      data.results.forEach(function (r) {
        if (r && r.host) map[String(r.host).toLowerCase()] = r.status;
      });
      baseline = { name: file.name, byHost: map, meta: data.meta || {} };
      ui["cmp-name"].textContent = file.name + " — " + Object.keys(map).length + " hosts"
        + (data.meta && data.meta.location ? " · " + data.meta.location : "");
      ui["cmp-clear"].disabled = false;
      if (data.interceptionDetected) toast("Heads up: the reference scan itself was intercepted.", true);
      renderCompare();
    };
    reader.readAsText(file);
  });

  ui["cmp-clear"].addEventListener("click", function () {
    baseline = null;
    ui["cmp-file"].value = "";
    ui["cmp-name"].textContent = "";
    ui["cmp-clear"].disabled = true;
    ui["cmp-out"].textContent = "";
  });

  /* ---------- go ---------- */
  loadTargets();
})();
