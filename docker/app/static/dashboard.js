(function () {
  var C = window.CATALOG || { rows: [], series: [], defaultDays: 30, pageSize: 24 };
  var tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  var tzEl = document.getElementById("tzLabel");
  var tzFoot = document.getElementById("tzFooter");
  if (tzEl) tzEl.textContent = tz;
  if (tzFoot) tzFoot.textContent = tz;

  function localDay(iso) {
    var t = Date.parse(iso || "");
    if (!isFinite(t)) return "";
    var parts = new Intl.DateTimeFormat("en-CA", {
      timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit"
    }).formatToParts(new Date(t));
    var y = "", m = "", d = "";
    parts.forEach(function (p) {
      if (p.type === "year") y = p.value;
      if (p.type === "month") m = p.value;
      if (p.type === "day") d = p.value;
    });
    return y + "-" + m + "-" + d;
  }
  function fmt(iso) {
    var t = Date.parse(iso || "");
    if (!isFinite(t)) return iso || "—";
    return new Intl.DateTimeFormat(undefined, {
      timeZone: tz, month: "short", day: "2-digit", year: "numeric",
      hour: "2-digit", minute: "2-digit", hour12: false
    }).format(new Date(t));
  }
  function fmtDayLabel(day) {
    var t = Date.parse(day + "T12:00:00");
    if (!isFinite(t)) return day;
    return new Intl.DateTimeFormat(undefined, { timeZone: tz, month: "short", day: "2-digit" }).format(new Date(t));
  }
  function shiftDay(day, delta) {
    var parts = String(day || "").split("-");
    if (parts.length !== 3) return "";
    var dt = new Date(Number(parts[0]), Number(parts[1]) - 1, Number(parts[2]) + delta, 12, 0, 0);
    return localDay(dt.toISOString());
  }
  function titleWord(s) {
    s = String(s || "");
    if (!s) return "—";
    if (s.toLowerCase() === "maven") return "Java";
    return s.charAt(0).toUpperCase() + s.slice(1);
  }
  function signed(n) {
    n = Number(n) || 0;
    return (n > 0 ? "+" : "") + n.toLocaleString();
  }
  function deltaClass(n) {
    n = Number(n) || 0;
    return n > 0 ? "delta-up" : (n < 0 ? "delta-down" : "delta-flat");
  }
  function escHtml(s) {
    return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  function pctText(now, then) {
    then = Number(then) || 0;
    now = Number(now) || 0;
    if (!then) return "";
    var p = ((now - then) / then) * 100;
    return (p > 0 ? "+" : "") + p.toFixed(1) + "%";
  }

  var latestAt = "";
  (C.rows || []).forEach(function (r) {
    if (String(r.t) > latestAt) latestAt = String(r.t);
  });
  var latestEl = document.getElementById("latestStamp");
  if (latestEl) latestEl.textContent = latestAt ? fmt(latestAt) : "—";
  var pkgTotal = 0, verTotal = 0;
  (C.rows || []).forEach(function (r) {
    if (String(r.t) !== latestAt) return;
    pkgTotal += Number(r.packages) || 0;
    verTotal += Number(r.versions) || 0;
  });
  var pkgEl = document.getElementById("totalPackages");
  var verEl = document.getElementById("totalVersions");
  if (pkgEl) pkgEl.textContent = pkgTotal.toLocaleString();
  if (verEl) verEl.textContent = verTotal.toLocaleString();

  var snapBody = document.querySelector("#snapshotTable tbody");
  if (snapBody) {
    var latestRows = (C.rows || []).filter(function (r) { return String(r.t) === latestAt; });
    snapBody.innerHTML = latestRows.map(function (r) {
      var level = String(r.level || "");
      var levelClass = level === "validated" ? "badge badge-validated" : (level === "remediated" ? "badge badge-remediated" : "badge");
      return "<tr data-series='" + escHtml(r.ecosystem + "|" + level) + "'><td><span class='eco'>" + escHtml(titleWord(r.ecosystem)) +
        "</span></td><td><span class='" + levelClass + "'>" + escHtml(titleWord(level)) +
        "</span></td><td class='num'><span class='metric' data-metric='packages' data-value='" + (Number(r.packages) || 0) + "'>" +
        (Number(r.packages) || 0).toLocaleString() + "</span></td><td class='num'><span class='metric' data-metric='versions' data-value='" +
        (Number(r.versions) || 0) + "'>" + (Number(r.versions) || 0).toLocaleString() + "</span></td></tr>";
    }).join("") || "<tr><td colspan='4'>No rows yet. Run a snapshot.</td></tr>";
  }

  var chartDays = 30;
  var chartEco = "maven";
  var chartObj = null;
  function ecoLabel() {
    if (!chartEco) return "";
    var hit = (C.series || []).filter(function (s) { return String(s.key || "").indexOf(chartEco + "|") === 0; })[0];
    return hit ? String(hit.label || "").split(" · ")[0] : titleWord(chartEco);
  }
  function buildPayload(days) {
    var cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
    var byStamp = {}, stamps = [];
    (C.rows || []).forEach(function (r) {
      var t = Date.parse(r.t || "");
      if (!isFinite(t) || t < cutoff) return;
      if (!byStamp[r.t]) { byStamp[r.t] = {}; stamps.push(r.t); }
      byStamp[r.t][r.ecosystem + "|" + r.level] = r.packages;
    });
    stamps.sort();
    var dayLast = {}, dayOrder = [];
    stamps.forEach(function (stamp) {
      var day = localDay(stamp);
      if (!day) return;
      if (!dayLast[day]) dayOrder.push(day);
      dayLast[day] = stamp;
    });
    return {
      labels: dayOrder.map(fmtDayLabel),
      datasets: (C.series || []).map(function (s) {
        return {
          key: s.key, label: s.label, color: s.color,
          data: dayOrder.map(function (day) {
            var map = byStamp[dayLast[day]] || {};
            return Object.prototype.hasOwnProperty.call(map, s.key) ? map[s.key] : null;
          })
        };
      })
    };
  }
  function niceStep(span) {
    var rough = Math.max(span, 1) / 4;
    var pow = Math.pow(10, Math.floor(Math.log10(rough)));
    var err = rough / pow;
    var nice = err >= 7.5 ? 10 : (err >= 3.5 ? 5 : (err >= 1.5 ? 2 : 1));
    return nice * pow;
  }
  function fitScale(values, side) {
    var nums = (values || []).filter(function (v) { return v != null && isFinite(Number(v)); }).map(Number);
    var scale = {
      position: side || "left",
      beginAtZero: !nums.length,
      ticks: { color: "#9ca3af", callback: function (v) { return Math.round(Number(v)).toLocaleString(); } },
      grid: { color: side === "right" ? "transparent" : "rgba(255,255,255,0.04)", drawOnChartArea: side !== "right" }
    };
    if (!nums.length) return scale;
    var min = Math.min.apply(null, nums), max = Math.max.apply(null, nums);
    var pad = max > min ? (max - min) * 0.45 : Math.max(Math.abs(max) * 0.04, 1);
    var step = niceStep((max + pad) - Math.max(0, min - pad));
    var lo = Math.max(0, Math.floor(Math.max(0, min - pad) / step) * step);
    var hi = Math.ceil((max + pad) / step) * step;
    if (hi <= lo) hi = lo + step;
    if (hi <= max) hi = max + step;
    scale.beginAtZero = false;
    scale.min = lo;
    scale.max = hi;
    scale.ticks.stepSize = step;
    return scale;
  }
  function renderChart(days) {
    chartDays = Math.max(7, Math.min(365, Math.round(Number(days) || 30)));
    document.querySelectorAll("#trendDays .seg-btn").forEach(function (b) {
      var on = Number(b.getAttribute("data-days")) === chartDays;
      b.classList.toggle("is-active", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    document.querySelectorAll("#trendEco .seg-btn").forEach(function (b) {
      var on = (b.getAttribute("data-eco") || "") === chartEco;
      b.classList.toggle("is-active", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    var stat = document.getElementById("statTrend");
    if (stat) stat.textContent = chartDays + "d";
    var name = ecoLabel();
    var head = document.getElementById("trendHeading");
    if (head) head.textContent = "Package Trend (Last " + chartDays + " Days)" + (name ? " · " + name : "");
    var payload = buildPayload(chartDays);
    var shown = payload.datasets.filter(function (ds) {
      return !chartEco || String(ds.key || "").indexOf(chartEco + "|") === 0;
    });
    var split = !!chartEco && shown.length > 1;
    var range = document.getElementById("chartRange");
    if (range) {
      range.textContent = payload.labels.length
        ? (payload.labels[0] + " → " + payload.labels[payload.labels.length - 1] + " · " + payload.labels.length + " snapshot" + (payload.labels.length === 1 ? "" : "s") + (split ? " · each line scaled to its own range" : "") + " · " + tz)
        : "No snapshot data in this window yet.";
    }
    var ctx = document.getElementById("catalogChart");
    if (!ctx || !window.Chart) return;
    if (chartObj) chartObj.destroy();
    var scales = {
      x: { ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 10, color: "#9ca3af" }, grid: { color: "rgba(255,255,255,0.04)" } },
      y: chartEco ? fitScale(shown.length ? shown[0].data : [], "left") : { beginAtZero: true, ticks: { color: "#9ca3af", callback: function (v) { return Number(v).toLocaleString(); } }, grid: { color: "rgba(255,255,255,0.04)" } }
    };
    if (split) scales.y1 = fitScale(shown[1].data, "right");
    chartObj = new Chart(ctx, {
      type: "line",
      data: {
        labels: payload.labels,
        datasets: shown.map(function (ds, i) {
          return {
            label: ds.label, data: ds.data, borderColor: ds.color, backgroundColor: ds.color,
            yAxisID: split && i > 0 ? "y1" : "y", tension: 0.35,
            pointRadius: payload.labels.length > 40 ? 0 : 3, pointHoverRadius: 5, borderWidth: 2.25, spanGaps: true
          };
        })
      },
      options: {
        responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
        plugins: {
          legend: { position: "bottom", labels: { boxWidth: 10, usePointStyle: true, color: "#9ca3af", padding: 16 } },
          tooltip: { callbacks: { label: function (c) { var v = c.parsed.y; return c.dataset.label + ": " + (v == null ? "—" : Number(v).toLocaleString()); } } }
        },
        scales: scales
      }
    });
  }

  function dayMaps() {
    var latestStamp = {};
    (C.rows || []).forEach(function (r) {
      var day = localDay(r.t);
      if (!day) return;
      if (!latestStamp[day] || Date.parse(r.t) > Date.parse(latestStamp[day])) latestStamp[day] = String(r.t);
    });
    var dayKeys = Object.keys(latestStamp).sort();
    var maps = {};
    dayKeys.forEach(function (day) { maps[day] = { pkgs: {}, vers: {}, pkgTotal: 0, verTotal: 0 }; });
    (C.rows || []).forEach(function (r) {
      var day = localDay(r.t);
      if (!day || String(r.t) !== latestStamp[day]) return;
      var key = r.ecosystem + "|" + r.level;
      maps[day].pkgs[key] = Number(r.packages) || 0;
      maps[day].vers[key] = Number(r.versions) || 0;
    });
    dayKeys.forEach(function (day) {
      Object.keys(maps[day].pkgs).forEach(function (k) {
        maps[day].pkgTotal += maps[day].pkgs[k];
        maps[day].verTotal += maps[day].vers[k] || 0;
      });
    });
    return { dayKeys: dayKeys, maps: maps };
  }

  function renderSnapshotDelta(days) {
    days = Math.max(1, Math.round(Number(days) || 1));
    document.querySelectorAll("#snapshotDelta .seg-btn").forEach(function (b) {
      var on = Number(b.getAttribute("data-days")) === days;
      b.classList.toggle("is-active", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    var built = dayMaps();
    var dayKeys = built.dayKeys, maps = built.maps;
    var end = dayKeys.length ? dayKeys[dayKeys.length - 1] : "";
    var target = end ? shiftDay(end, -days) : "";
    var start = "";
    for (var i = 0; i < dayKeys.length; i++) {
      if (dayKeys[i] >= target && dayKeys[i] < end) { start = dayKeys[i]; break; }
    }
    if (!start) {
      for (var j = dayKeys.length - 1; j >= 0; j--) {
        if (dayKeys[j] <= target) { start = dayKeys[j]; break; }
      }
    }
    var comparable = !!(start && end && start !== end);
    var note = document.getElementById("snapshotDeltaNote");
    if (note) {
      if (!end) note.textContent = "No snapshot yet.";
      else if (!comparable) note.textContent = "No earlier snapshot to compare.";
      else if (start === target) note.textContent = "Added since " + fmtDayLabel(start) + " · last snapshot that day";
      else note.textContent = "Added since " + fmtDayLabel(start) + " · earliest snapshot in the last " + days + " day" + (days === 1 ? "" : "s");
    }
    document.querySelectorAll("#snapshotTable tbody tr[data-series]").forEach(function (tr) {
      var key = tr.getAttribute("data-series") || "";
      tr.querySelectorAll(".metric").forEach(function (el) {
        var now = Number(el.getAttribute("data-value")) || 0;
        var delta = null;
        if (comparable) {
          var bucket = el.getAttribute("data-metric") === "versions" ? "vers" : "pkgs";
          delta = now - ((maps[start][bucket][key]) || 0);
        }
        var badge = delta == null ? "" : "<span class='delta-badge " + deltaClass(delta) + "'>" + escHtml(signed(delta)) + "</span>";
        el.innerHTML = escHtml(now.toLocaleString()) + badge;
      });
    });
  }

  function renderPulse() {
    var stats = document.getElementById("pulseStats");
    var list = document.getElementById("pulseList");
    var range = document.getElementById("pulseRange");
    var daysEl = document.getElementById("pulseDays");
    if (!stats || !list) return;
    var built = dayMaps();
    var dayKeys = built.dayKeys, maps = built.maps;
    if (dayKeys.length < 2) {
      if (range) range.textContent = "Need snapshots from at least two different days.";
      stats.innerHTML = "";
      list.innerHTML = "";
      return;
    }
    var end = dayKeys[dayKeys.length - 1];
    var target = shiftDay(end, -3);
    var start = "";
    for (var i = dayKeys.length - 1; i >= 0; i--) {
      if (dayKeys[i] <= target) { start = dayKeys[i]; break; }
    }
    if (!start || start === end) {
      if (range) range.textContent = "Not enough history yet for a 3-day change.";
      return;
    }
    var now = maps[end], then = maps[start];
    if (range) {
      range.textContent = start === target
        ? (fmtDayLabel(start) + " → " + fmtDayLabel(end) + " · last snapshot each day")
        : ("Since " + fmtDayLabel(start) + " · nearest snapshot on or before " + fmtDayLabel(target));
    }
    function card(label, delta, nowN, thenN) {
      var pct = pctText(nowN, thenN);
      return "<article class='pulse-card'><p class='pulse-kicker'>" + escHtml(label) + "</p><p class='pulse-num " + deltaClass(delta) + "'>" +
        escHtml(signed(delta)) + "</p><p class='pulse-note'>" + escHtml(Number(nowN).toLocaleString()) + " now" +
        (pct ? " · " + pct : "") + " · was " + escHtml(Number(thenN).toLocaleString()) + "</p></article>";
    }
    stats.innerHTML = card("Packages", now.pkgTotal - then.pkgTotal, now.pkgTotal, then.pkgTotal) +
      card("Versions", now.verTotal - then.verTotal, now.verTotal, then.verTotal);
    var keys = {};
    Object.keys(now.pkgs).forEach(function (k) { keys[k] = true; });
    Object.keys(then.pkgs).forEach(function (k) { keys[k] = true; });
    var rows = Object.keys(keys).map(function (k) {
      var parts = k.split("|");
      return { name: titleWord(parts[0]), level: titleWord(parts[1] || ""), pkg: (now.pkgs[k] || 0) - (then.pkgs[k] || 0) };
    }).sort(function (a, b) { return Math.abs(b.pkg) - Math.abs(a.pkg); });
    var maxAbs = rows.reduce(function (m, r) { return Math.max(m, Math.abs(r.pkg)); }, 0);
    list.innerHTML = rows.map(function (r) {
      var width = !r.pkg || !maxAbs ? 0 : Math.max(6, Math.round(Math.abs(r.pkg) / maxAbs * 100));
      return "<div class='pulse-row'><div class='pulse-name'>" + escHtml(r.name) + "<small>" + escHtml(r.level) + "</small></div>" +
        "<div class='pulse-track' aria-hidden='true'><i class='" + (r.pkg < 0 ? "is-down" : "") + "' style='width:" + width + "%'></i></div>" +
        "<div class='pulse-delta " + deltaClass(r.pkg) + "'>" + escHtml(signed(r.pkg)) + "</div></div>";
    }).join("");
    if (daysEl) daysEl.innerHTML = "";
  }

  document.querySelectorAll("#trendDays .seg-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { renderChart(Number(btn.getAttribute("data-days")) || 30); });
  });
  document.querySelectorAll("#trendEco .seg-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { chartEco = btn.getAttribute("data-eco") || ""; renderChart(chartDays); });
  });
  document.querySelectorAll("#snapshotDelta .seg-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { renderSnapshotDelta(Number(btn.getAttribute("data-days")) || 1); });
  });
  renderSnapshotDelta(1);
  renderChart(30);
  renderPulse();

  var page = 1, pageSize = C.pageSize || 24;
  var fromEl = document.getElementById("histFrom");
  var toEl = document.getElementById("histTo");
  function historyRows() {
    var from = fromEl && fromEl.value || "";
    var to = toEl && toEl.value || "";
    return (C.rows || []).slice().reverse().filter(function (r) {
      var day = localDay(r.t);
      if (from && day < from) return false;
      if (to && day > to) return false;
      return true;
    });
  }
  function renderHistory() {
    var rows = historyRows();
    var pages = Math.max(1, Math.ceil(rows.length / pageSize));
    if (page > pages) page = pages;
    var slice = rows.slice((page - 1) * pageSize, page * pageSize);
    var body = document.getElementById("historyBody");
    var countEl = document.getElementById("historyCountLabel");
    if (countEl) countEl.textContent = rows.length + " row" + (rows.length === 1 ? "" : "s");
    if (body) {
      body.innerHTML = slice.map(function (r) {
        var level = String(r.level || "");
        var levelClass = level === "validated" ? "badge badge-validated" : "badge badge-remediated";
        var cls = String(r.t) === latestAt ? " class='latest'" : "";
        return "<tr" + cls + "><td class='stamp'>" + escHtml(fmt(r.t)) + "</td><td>" + escHtml(titleWord(r.ecosystem)) +
          "</td><td><span class='" + levelClass + "'>" + escHtml(titleWord(level)) + "</span></td><td class='num'>" +
          (Number(r.packages) || 0).toLocaleString() + "</td><td class='num'>" + (Number(r.versions) || 0).toLocaleString() + "</td></tr>";
      }).join("") || "<tr><td colspan='5'>No rows</td></tr>";
    }
    var pager = document.getElementById("historyPager");
    if (pager) pager.hidden = rows.length <= pageSize;
    var label = document.getElementById("histPageLabel");
    if (label) label.textContent = "Page " + page + " of " + pages;
    var prev = document.getElementById("histPrev");
    var next = document.getElementById("histNext");
    if (prev) prev.disabled = page <= 1;
    if (next) next.disabled = page >= pages;
  }
  if (fromEl) fromEl.addEventListener("change", function () { page = 1; renderHistory(); });
  if (toEl) toEl.addEventListener("change", function () { page = 1; renderHistory(); });
  var clearBtn = document.getElementById("histClearDates");
  if (clearBtn) clearBtn.addEventListener("click", function () {
    if (fromEl) fromEl.value = "";
    if (toEl) toEl.value = "";
    page = 1;
    renderHistory();
  });
  var prevBtn = document.getElementById("histPrev");
  var nextBtn = document.getElementById("histNext");
  var sizeEl = document.getElementById("histPageSize");
  if (prevBtn) prevBtn.addEventListener("click", function () { page -= 1; renderHistory(); });
  if (nextBtn) nextBtn.addEventListener("click", function () { page += 1; renderHistory(); });
  if (sizeEl) sizeEl.addEventListener("change", function () { pageSize = Number(sizeEl.value) || 24; page = 1; renderHistory(); });
  renderHistory();
})();
