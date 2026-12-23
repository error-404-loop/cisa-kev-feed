/**
 * CISA KEV Feed — pure filtering, presets, date math, stats, sorting,
 * and ticket-summary formatting. Works in the browser (window.CisaKevFeed)
 * and in Node (module.exports).
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.CisaKevFeed = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  var PAGE_SIZE = 50;
  var DUE_SOON_DAYS = 21;
  var LAST_7_DAYS = 7;
  var LAST_30_DAYS = 30;

  var PRESETS = {
    all: "all",
    microsoft: "microsoft",
    last30: "last30",
    ransomware: "ransomware",
    dueSoon: "dueSoon",
  };

  var SORTS = {
    newest: "newest",
    due: "due",
    cve: "cve",
  };

  var MICROSOFT_TERMS = [
    "microsoft",
    "windows",
    "exchange",
    "office",
    "sharepoint",
    "teams",
    "entra",
    "azure",
    "edge",
  ];

  var SEARCH_FIELDS = [
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "shortDescription",
  ];

  function isPlainObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function asString(value) {
    return value == null ? "" : String(value);
  }

  function normalizeQuery(query) {
    return asString(query).trim().toLowerCase();
  }

  function parseISODate(value) {
    var text = asString(value).trim();
    var match = /^(\d{4})-(\d{2})-(\d{2})/.exec(text);
    if (!match) return null;
    var year = Number(match[1]);
    var month = Number(match[2]);
    var day = Number(match[3]);
    var date = new Date(Date.UTC(year, month - 1, day));
    if (
      date.getUTCFullYear() !== year ||
      date.getUTCMonth() !== month - 1 ||
      date.getUTCDate() !== day
    ) {
      return null;
    }
    return date;
  }

  function startOfUtcDay(value) {
    if (value instanceof Date && !isNaN(value.getTime())) {
      return new Date(
        Date.UTC(value.getUTCFullYear(), value.getUTCMonth(), value.getUTCDate())
      );
    }
    if (typeof value === "string") {
      var parsed = parseISODate(value);
      if (parsed) return parsed;
    }
    var now = new Date();
    return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  }

  function addUtcDays(date, days) {
    var next = new Date(date.getTime());
    next.setUTCDate(next.getUTCDate() + days);
    return next;
  }

  function daysBetween(fromDate, toDate) {
    var ms = startOfUtcDay(toDate).getTime() - startOfUtcDay(fromDate).getTime();
    return Math.round(ms / 86400000);
  }

  function formatISODate(date) {
    var d = startOfUtcDay(date);
    var month = String(d.getUTCMonth() + 1).padStart(2, "0");
    var day = String(d.getUTCDate()).padStart(2, "0");
    return d.getUTCFullYear() + "-" + month + "-" + day;
  }

  function formatDisplayDate(value) {
    var parsed = parseISODate(value);
    if (!parsed) return asString(value) || "—";
    return parsed.toLocaleDateString("en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
      timeZone: "UTC",
    });
  }

  function formatReleased(value) {
    var text = asString(value).trim();
    if (!text) return "—";
    var date = new Date(text);
    if (isNaN(date.getTime())) {
      return formatDisplayDate(text);
    }
    return date.toLocaleString("en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      timeZone: "UTC",
      timeZoneName: "short",
    });
  }

  function isValidCatalog(data) {
    return isPlainObject(data) && Array.isArray(data.vulnerabilities);
  }

  function getVulnerabilities(catalog) {
    if (!isValidCatalog(catalog)) return [];
    return catalog.vulnerabilities.filter(isPlainObject);
  }

  function haystackFor(vuln) {
    return SEARCH_FIELDS.map(function (field) {
      return asString(vuln[field]);
    })
      .join(" ")
      .toLowerCase();
  }

  function matchesSearch(vuln, query) {
    var needle = normalizeQuery(query);
    if (!needle) return true;
    return haystackFor(vuln).indexOf(needle) !== -1;
  }

  function microsoftBlob(vuln) {
    return (asString(vuln.vendorProject) + " " + asString(vuln.product)).toLowerCase();
  }

  function matchesMicrosoft(vuln) {
    var blob = microsoftBlob(vuln);
    return MICROSOFT_TERMS.some(function (term) {
      return blob.indexOf(term) !== -1;
    });
  }

  function isKnownRansomware(vuln) {
    return asString(vuln.knownRansomwareCampaignUse).toLowerCase() === "known";
  }

  function isAddedWithinDays(vuln, days, today) {
    var added = parseISODate(vuln.dateAdded);
    if (!added) return false;
    var cutoff = addUtcDays(startOfUtcDay(today), -days);
    return added.getTime() >= cutoff.getTime();
  }

  function dueStatus(vuln, today, soonDays) {
    var due = parseISODate(vuln.dueDate);
    if (!due) {
      return { kind: "none", days: null, soon: false, overdue: false };
    }
    var days = daysBetween(today, due);
    var windowDays = soonDays == null ? DUE_SOON_DAYS : soonDays;
    if (days < 0) {
      return { kind: "overdue", days: days, soon: false, overdue: true };
    }
    if (days <= windowDays) {
      return { kind: "soon", days: days, soon: true, overdue: false };
    }
    return { kind: "later", days: days, soon: false, overdue: false };
  }

  function isDueSoon(vuln, today, soonDays) {
    var status = dueStatus(vuln, today, soonDays);
    return status.soon;
  }

  function matchesPreset(vuln, preset, today) {
    var key = asString(preset) || PRESETS.all;
    if (key === PRESETS.microsoft) return matchesMicrosoft(vuln);
    if (key === PRESETS.last30) return isAddedWithinDays(vuln, LAST_30_DAYS, today);
    if (key === PRESETS.ransomware) return isKnownRansomware(vuln);
    if (key === PRESETS.dueSoon) return isDueSoon(vuln, today, DUE_SOON_DAYS);
    return true;
  }

  function matchesVendor(vuln, vendor) {
    var selected = asString(vendor).trim();
    if (!selected || selected === "all") return true;
    return asString(vuln.vendorProject) === selected;
  }

  function compareCveIds(a, b) {
    return asString(a).localeCompare(asString(b), "en", {
      numeric: true,
      sensitivity: "base",
    });
  }

  function sortVulnerabilities(list, sortKey) {
    var items = list.slice();
    var key = asString(sortKey) || SORTS.newest;
    items.sort(function (a, b) {
      if (key === SORTS.due) {
        var dueA = parseISODate(a.dueDate);
        var dueB = parseISODate(b.dueDate);
        if (dueA && dueB && dueA.getTime() !== dueB.getTime()) {
          return dueA.getTime() - dueB.getTime();
        }
        if (dueA && !dueB) return -1;
        if (!dueA && dueB) return 1;
        return compareCveIds(a.cveID, b.cveID);
      }
      if (key === SORTS.cve) {
        return compareCveIds(a.cveID, b.cveID);
      }
      var addedA = parseISODate(a.dateAdded);
      var addedB = parseISODate(b.dateAdded);
      if (addedA && addedB && addedA.getTime() !== addedB.getTime()) {
        return addedB.getTime() - addedA.getTime();
      }
      if (addedA && !addedB) return -1;
      if (!addedA && addedB) return 1;
      return compareCveIds(b.cveID, a.cveID);
    });
    return items;
  }

  function filterVulnerabilities(list, options) {
    var opts = options || {};
    var today = startOfUtcDay(opts.today);
    return list.filter(function (vuln) {
      return (
        matchesSearch(vuln, opts.query) &&
        matchesPreset(vuln, opts.preset, today) &&
        matchesVendor(vuln, opts.vendor)
      );
    });
  }

  function queryCatalog(catalog, options) {
    var opts = options || {};
    var filtered = filterVulnerabilities(getVulnerabilities(catalog), opts);
    return sortVulnerabilities(filtered, opts.sort);
  }

  function paginate(list, visibleCount) {
    var size = visibleCount == null ? PAGE_SIZE : Math.max(0, Number(visibleCount) || 0);
    return {
      items: list.slice(0, size),
      shown: Math.min(list.length, size),
      total: list.length,
      hasMore: list.length > size,
      pageSize: PAGE_SIZE,
    };
  }

  function vendorCounts(list) {
    var counts = Object.create(null);
    list.forEach(function (vuln) {
      var vendor = asString(vuln.vendorProject).trim() || "Unknown";
      counts[vendor] = (counts[vendor] || 0) + 1;
    });
    return Object.keys(counts)
      .map(function (name) {
        return { name: name, count: counts[name] };
      })
      .sort(function (a, b) {
        if (b.count !== a.count) return b.count - a.count;
        return a.name.localeCompare(b.name, "en", { sensitivity: "base" });
      });
  }

  function computeStats(catalog, today) {
    var list = getVulnerabilities(catalog);
    var day = startOfUtcDay(today);
    var addedLast7 = 0;
    var addedLast30 = 0;
    var ransomware = 0;
    list.forEach(function (vuln) {
      if (isAddedWithinDays(vuln, LAST_7_DAYS, day)) addedLast7 += 1;
      if (isAddedWithinDays(vuln, LAST_30_DAYS, day)) addedLast30 += 1;
      if (isKnownRansomware(vuln)) ransomware += 1;
    });
    return {
      total: list.length,
      catalogCount: isValidCatalog(catalog) && typeof catalog.count === "number" ? catalog.count : list.length,
      addedLast7: addedLast7,
      addedLast30: addedLast30,
      ransomware: ransomware,
      catalogVersion: isValidCatalog(catalog) ? asString(catalog.catalogVersion) : "",
      dateReleased: isValidCatalog(catalog) ? asString(catalog.dateReleased) : "",
      title: isValidCatalog(catalog) ? asString(catalog.title) : "",
    };
  }

  function nvdUrl(cveID) {
    return "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(asString(cveID));
  }

  function formatTicketSummary(vuln) {
    var item = vuln || {};
    var ransomware = asString(item.knownRansomwareCampaignUse) || "Unknown";
    var lines = [
      asString(item.cveID) || "Unknown CVE",
      "Vendor: " + (asString(item.vendorProject) || "Unknown"),
      "Product: " + (asString(item.product) || "Unknown"),
      "Name: " + (asString(item.vulnerabilityName) || "—"),
      "Date Added: " + (asString(item.dateAdded) || "—"),
      "Due Date: " + (asString(item.dueDate) || "—"),
      "Known Ransomware Use: " + ransomware,
      "NVD: " + nvdUrl(item.cveID),
      "",
      "Description:",
      asString(item.shortDescription) || "—",
      "",
      "Required Action:",
      asString(item.requiredAction) || "—",
    ];
    if (asString(item.notes).trim()) {
      lines.push("", "Notes:", asString(item.notes).trim());
    }
    return lines.join("\n");
  }

  function parseQueryParams(search) {
    var params = new URLSearchParams(
      typeof search === "string" ? search.replace(/^\?/, "") : ""
    );
    var preset = params.get("preset") || PRESETS.all;
    if (!PRESETS[preset]) preset = PRESETS.all;
    var sort = params.get("sort") || SORTS.newest;
    if (!SORTS[sort]) sort = SORTS.newest;
    return {
      query: params.get("q") || "",
      preset: preset,
      vendor: params.get("vendor") || "all",
      sort: sort,
    };
  }

  function buildQueryParams(state) {
    var params = new URLSearchParams();
    var query = asString(state && state.query).trim();
    var preset = (state && state.preset) || PRESETS.all;
    var vendor = (state && state.vendor) || "all";
    var sort = (state && state.sort) || SORTS.newest;
    if (query) params.set("q", query);
    if (preset && preset !== PRESETS.all) params.set("preset", preset);
    if (vendor && vendor !== "all") params.set("vendor", vendor);
    if (sort && sort !== SORTS.newest) params.set("sort", sort);
    var text = params.toString();
    return text ? "?" + text : "";
  }

  return {
    PAGE_SIZE: PAGE_SIZE,
    DUE_SOON_DAYS: DUE_SOON_DAYS,
    LAST_7_DAYS: LAST_7_DAYS,
    LAST_30_DAYS: LAST_30_DAYS,
    PRESETS: PRESETS,
    SORTS: SORTS,
    MICROSOFT_TERMS: MICROSOFT_TERMS,
    SEARCH_FIELDS: SEARCH_FIELDS,
    parseISODate: parseISODate,
    startOfUtcDay: startOfUtcDay,
    addUtcDays: addUtcDays,
    daysBetween: daysBetween,
    formatISODate: formatISODate,
    formatDisplayDate: formatDisplayDate,
    formatReleased: formatReleased,
    isValidCatalog: isValidCatalog,
    getVulnerabilities: getVulnerabilities,
    matchesSearch: matchesSearch,
    matchesMicrosoft: matchesMicrosoft,
    isKnownRansomware: isKnownRansomware,
    isAddedWithinDays: isAddedWithinDays,
    dueStatus: dueStatus,
    isDueSoon: isDueSoon,
    matchesPreset: matchesPreset,
    matchesVendor: matchesVendor,
    compareCveIds: compareCveIds,
    sortVulnerabilities: sortVulnerabilities,
    filterVulnerabilities: filterVulnerabilities,
    queryCatalog: queryCatalog,
    paginate: paginate,
    vendorCounts: vendorCounts,
    computeStats: computeStats,
    nvdUrl: nvdUrl,
    formatTicketSummary: formatTicketSummary,
    parseQueryParams: parseQueryParams,
    buildQueryParams: buildQueryParams,
  };
});
