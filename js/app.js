(function () {
  "use strict";

  var core = window.CisaKevFeed;
  var PAGE_SIZE = core.PAGE_SIZE;

  var state = {
    catalog: null,
    query: "",
    preset: "all",
    vendor: "all",
    sort: "newest",
    visible: PAGE_SIZE,
    today: core.startOfUtcDay(new Date()),
  };

  var els = {
    status: document.getElementById("status"),
    error: document.getElementById("load-error"),
    kpiTotal: document.getElementById("kpi-total"),
    kpiLast7: document.getElementById("kpi-last7"),
    kpiLast30: document.getElementById("kpi-last30"),
    kpiRansom: document.getElementById("kpi-ransom"),
    kpiVersion: document.getElementById("kpi-version"),
    kpiReleased: document.getElementById("kpi-released"),
    search: document.getElementById("search"),
    vendor: document.getElementById("vendor"),
    sort: document.getElementById("sort"),
    pills: Array.prototype.slice.call(document.querySelectorAll("[data-preset]")),
    resultsMeta: document.getElementById("results-meta"),
    list: document.getElementById("vuln-list"),
    empty: document.getElementById("empty"),
    moreWrap: document.getElementById("more-wrap"),
    moreBtn: document.getElementById("show-more"),
  };

  function setText(el, value) {
    if (el) el.textContent = value;
  }

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function currentResults() {
    return core.queryCatalog(state.catalog, {
      query: state.query,
      preset: state.preset,
      vendor: state.vendor,
      sort: state.sort,
      today: state.today,
    });
  }

  function syncUrl() {
    var next = core.buildQueryParams(state);
    var url = window.location.pathname + next + window.location.hash;
    window.history.replaceState(null, "", url);
  }

  function applyUrlState() {
    var parsed = core.parseQueryParams(window.location.search);
    state.query = parsed.query;
    state.preset = parsed.preset;
    state.vendor = parsed.vendor;
    state.sort = parsed.sort;
    els.search.value = state.query;
    els.sort.value = state.sort;
  }

  function renderPills() {
    els.pills.forEach(function (btn) {
      var active = btn.getAttribute("data-preset") === state.preset;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function populateVendors() {
    var vendors = core.vendorCounts(core.getVulnerabilities(state.catalog));
    var html = ['<option value="all">All vendors</option>'];
    vendors.forEach(function (item) {
      html.push(
        '<option value="' +
          escapeHtml(item.name) +
          '">' +
          escapeHtml(item.name) +
          " (" +
          item.count +
          ")</option>"
      );
    });
    els.vendor.innerHTML = html.join("");
    var exists = vendors.some(function (item) {
      return item.name === state.vendor;
    });
    if (state.vendor !== "all" && !exists) state.vendor = "all";
    els.vendor.value = state.vendor;
  }

  function renderStats() {
    var stats = core.computeStats(state.catalog, state.today);
    setText(els.kpiTotal, String(stats.total));
    setText(els.kpiLast7, String(stats.addedLast7));
    setText(els.kpiLast30, String(stats.addedLast30));
    setText(els.kpiRansom, String(stats.ransomware));
    setText(els.kpiVersion, stats.catalogVersion || "—");
    setText(els.kpiReleased, core.formatReleased(stats.dateReleased));
  }

  function dueLabel(vuln) {
    var status = core.dueStatus(vuln, state.today);
    var dateText = core.formatDisplayDate(vuln.dueDate);
    if (status.kind === "overdue") {
      return { text: dateText + " · overdue", className: "due is-overdue" };
    }
    if (status.kind === "soon") {
      var suffix =
        status.days === 0 ? "today" : status.days === 1 ? "1 day" : status.days + " days";
      return { text: dateText + " · " + suffix, className: "due is-soon" };
    }
    return { text: dateText, className: "due" };
  }

  function cardHtml(vuln) {
    var due = dueLabel(vuln);
    var ransomwareKnown = core.isKnownRansomware(vuln);
    var ransomClass = ransomwareKnown ? "badge-ransom is-known" : "badge-ransom";
    var ransomText = ransomwareKnown ? "Known" : vuln.knownRansomwareCampaignUse || "Unknown";
    return (
      '<article class="card" data-cve="' +
      escapeHtml(vuln.cveID) +
      '">' +
      '<div class="card-top">' +
      '<a class="cve" href="' +
      escapeHtml(core.nvdUrl(vuln.cveID)) +
      '" target="_blank" rel="noopener noreferrer">' +
      escapeHtml(vuln.cveID) +
      "</a>" +
      '<span class="' +
      ransomClass +
      '">Ransomware: ' +
      escapeHtml(ransomText) +
      "</span>" +
      "</div>" +
      '<p class="vendor-line"><span>' +
      escapeHtml(vuln.vendorProject || "Unknown vendor") +
      "</span> · <span>" +
      escapeHtml(vuln.product || "Unknown product") +
      "</span></p>" +
      "<h3>" +
      escapeHtml(vuln.vulnerabilityName || "Untitled vulnerability") +
      "</h3>" +
      '<dl class="meta">' +
      "<div><dt>Added</dt><dd>" +
      escapeHtml(core.formatDisplayDate(vuln.dateAdded)) +
      "</dd></div>" +
      "<div><dt>Due</dt><dd class=\"" +
      due.className +
      '">' +
      escapeHtml(due.text) +
      "</dd></div>" +
      "</dl>" +
      '<p class="desc">' +
      escapeHtml(vuln.shortDescription || "") +
      "</p>" +
      '<p class="action"><span>Required action</span> ' +
      escapeHtml(vuln.requiredAction || "—") +
      "</p>" +
      '<div class="card-actions">' +
      '<button type="button" class="btn copy-btn" data-copy="' +
      escapeHtml(vuln.cveID) +
      '">Copy Summary</button>' +
      "</div>" +
      "</article>"
    );
  }

  function findVuln(cveID) {
    var list = core.getVulnerabilities(state.catalog);
    for (var i = 0; i < list.length; i += 1) {
      if (list[i].cveID === cveID) return list[i];
    }
    return null;
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.left = "-9999px";
      document.body.appendChild(area);
      area.select();
      try {
        document.execCommand("copy");
        resolve();
      } catch (err) {
        reject(err);
      } finally {
        document.body.removeChild(area);
      }
    });
  }

  function renderResults() {
    var results = currentResults();
    var page = core.paginate(results, state.visible);
    els.list.innerHTML = page.items.map(cardHtml).join("");
    els.empty.hidden = results.length !== 0;
    els.moreWrap.hidden = !page.hasMore;
    setText(
      els.resultsMeta,
      results.length === 0
        ? "No matching KEVs"
        : "Showing " + page.shown + " of " + results.length + " matching KEVs"
    );
    setText(
      els.moreBtn,
      "Show more (" + Math.min(PAGE_SIZE, results.length - page.shown) + ")"
    );
    renderPills();
    syncUrl();
  }

  function resetVisible() {
    state.visible = PAGE_SIZE;
  }

  function bindEvents() {
    els.search.addEventListener("input", function () {
      state.query = els.search.value;
      resetVisible();
      renderResults();
    });

    els.vendor.addEventListener("change", function () {
      state.vendor = els.vendor.value;
      resetVisible();
      renderResults();
    });

    els.sort.addEventListener("change", function () {
      state.sort = els.sort.value;
      resetVisible();
      renderResults();
    });

    els.pills.forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.preset = btn.getAttribute("data-preset") || "all";
        resetVisible();
        renderResults();
      });
    });

    els.moreBtn.addEventListener("click", function () {
      state.visible += PAGE_SIZE;
      renderResults();
    });

    els.list.addEventListener("click", function (event) {
      var btn = event.target.closest("[data-copy]");
      if (!btn) return;
      var vuln = findVuln(btn.getAttribute("data-copy"));
      if (!vuln) return;
      copyText(core.formatTicketSummary(vuln)).then(
        function () {
          btn.classList.add("is-copied");
          btn.textContent = "Copied";
          window.setTimeout(function () {
            btn.classList.remove("is-copied");
            btn.textContent = "Copy Summary";
          }, 1600);
        },
        function () {
          btn.textContent = "Copy failed";
        }
      );
    });
  }

  function showError(message) {
    els.error.hidden = false;
    els.error.textContent = message;
    els.status.hidden = true;
  }

  function loadCatalog() {
    setText(els.status, "Loading CISA KEV catalog…");
    return fetch("data/kev.json", { cache: "no-cache" })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("Could not load data/kev.json (" + response.status + ")");
        }
        return response.json();
      })
      .then(function (catalog) {
        if (!core.isValidCatalog(catalog) || catalog.vulnerabilities.length === 0) {
          throw new Error("KEV catalog is missing a vulnerabilities array.");
        }
        state.catalog = catalog;
        els.status.hidden = true;
        els.error.hidden = true;
        applyUrlState();
        populateVendors();
        renderStats();
        renderResults();
      })
      .catch(function (err) {
        showError(err && err.message ? err.message : "Failed to load the KEV catalog.");
      });
  }

  bindEvents();
  loadCatalog();
})();
