"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const core = require("../js/core.js");

const TODAY = "2026-12-23";

function vuln(overrides) {
  return Object.assign(
    {
      cveID: "CVE-2026-0001",
      vendorProject: "Example",
      product: "Widget",
      vulnerabilityName: "Example Widget Flaw",
      dateAdded: "2026-12-20",
      shortDescription: "A sample description about remote code execution.",
      requiredAction: "Apply updates per vendor instructions.",
      dueDate: "2027-01-15",
      knownRansomwareCampaignUse: "Unknown",
      notes: "https://example.test/advisory",
    },
    overrides
  );
}

const SAMPLE = {
  title: "CISA Catalog of Known Exploited Vulnerabilities",
  catalogVersion: "2026.12.22",
  dateReleased: "2026-12-22T17:44:22.387Z",
  count: 6,
  vulnerabilities: [
    vuln({
      cveID: "CVE-2026-1001",
      vendorProject: "Microsoft",
      product: "Windows",
      vulnerabilityName: "Windows Kernel Elevation of Privilege Vulnerability",
      dateAdded: "2026-12-22",
      dueDate: "2026-12-25",
      knownRansomwareCampaignUse: "Known",
      shortDescription: "Windows kernel privilege issue.",
    }),
    vuln({
      cveID: "CVE-2026-1002",
      vendorProject: "Microsoft",
      product: "Exchange Server",
      vulnerabilityName: "Microsoft Exchange Server Remote Code Execution Vulnerability",
      dateAdded: "2026-12-10",
      dueDate: "2026-12-30",
      knownRansomwareCampaignUse: "Unknown",
      shortDescription: "Exchange remote code execution.",
    }),
    vuln({
      cveID: "CVE-2026-1003",
      vendorProject: "Cisco",
      product: "Adaptive Security Appliance",
      vulnerabilityName: "Cisco ASA Command Injection Vulnerability",
      dateAdded: "2026-11-01",
      dueDate: "2026-12-01",
      knownRansomwareCampaignUse: "Known",
      shortDescription: "Cisco ASA command injection.",
    }),
    vuln({
      cveID: "CVE-2025-2001",
      vendorProject: "Google",
      product: "Chromium Edge Integration",
      vulnerabilityName: "Chromium type confusion",
      dateAdded: "2026-12-18",
      dueDate: "2027-02-01",
      knownRansomwareCampaignUse: "Unknown",
      shortDescription: "Type confusion in a browser component.",
    }),
    vuln({
      cveID: "CVE-2024-3000",
      vendorProject: "Apache",
      product: "Log4j",
      vulnerabilityName: "Apache Log4j Remote Code Execution Vulnerability",
      dateAdded: "2021-12-10",
      dueDate: "2021-12-24",
      knownRansomwareCampaignUse: "Known",
      shortDescription: "JNDI lookup remote code execution.",
    }),
    vuln({
      cveID: "CVE-2026-1004",
      vendorProject: "Ivanti",
      product: "Connect Secure",
      vulnerabilityName: "Ivanti Connect Secure Authentication Bypass",
      dateAdded: "2026-12-16",
      dueDate: "2027-01-06",
      knownRansomwareCampaignUse: "Unknown",
      shortDescription: "Authentication bypass on VPN appliances.",
    }),
  ],
};

describe("catalog validation", () => {
  it("accepts an object with a vulnerabilities array", () => {
    assert.equal(core.isValidCatalog(SAMPLE), true);
    assert.equal(core.getVulnerabilities(SAMPLE).length, 6);
  });

  it("rejects missing, non-object, or non-array catalogs", () => {
    assert.equal(core.isValidCatalog(null), false);
    assert.equal(core.isValidCatalog([]), false);
    assert.equal(core.isValidCatalog({}), false);
    assert.equal(core.isValidCatalog({ vulnerabilities: {} }), false);
    assert.deepEqual(core.getVulnerabilities({ vulnerabilities: "nope" }), []);
  });

  it("loads the seeded official catalog", () => {
    const raw = fs.readFileSync(path.join(__dirname, "..", "data", "kev.json"), "utf8");
    const catalog = JSON.parse(raw);
    assert.equal(core.isValidCatalog(catalog), true);
    assert.ok(catalog.vulnerabilities.length > 0);
    assert.equal(typeof catalog.catalogVersion, "string");
    assert.equal(typeof catalog.dateReleased, "string");
  });
});

describe("date math", () => {
  it("parses valid ISO dates and rejects impossible ones", () => {
    const parsed = core.parseISODate("2026-12-23");
    assert.equal(parsed.toISOString(), "2026-12-23T00:00:00.000Z");
    assert.equal(core.parseISODate("2026-02-30"), null);
    assert.equal(core.parseISODate("not-a-date"), null);
    assert.equal(core.parseISODate(""), null);
  });

  it("counts whole UTC days between dates", () => {
    assert.equal(core.daysBetween("2026-12-23", "2026-12-25"), 2);
    assert.equal(core.daysBetween("2026-12-23", "2026-12-23"), 0);
    assert.equal(core.daysBetween("2026-12-23", "2026-12-01"), -22);
  });

  it("treats last-N-day windows as inclusive of the cutoff date", () => {
    assert.equal(core.isAddedWithinDays(vuln({ dateAdded: "2026-12-16" }), 7, TODAY), true);
    assert.equal(core.isAddedWithinDays(vuln({ dateAdded: "2026-12-15" }), 7, TODAY), false);
    assert.equal(core.isAddedWithinDays(vuln({ dateAdded: "2026-11-23" }), 30, TODAY), true);
    assert.equal(core.isAddedWithinDays(vuln({ dateAdded: "2026-11-22" }), 30, TODAY), false);
  });

  it("classifies due-soon, overdue, and later due dates", () => {
    assert.deepEqual(core.dueStatus(vuln({ dueDate: "2026-12-23" }), TODAY), {
      kind: "soon",
      days: 0,
      soon: true,
      overdue: false,
    });
    assert.equal(core.isDueSoon(vuln({ dueDate: "2027-01-13" }), TODAY), true);
    assert.equal(core.isDueSoon(vuln({ dueDate: "2027-01-14" }), TODAY), false);
    assert.equal(core.dueStatus(vuln({ dueDate: "2026-12-01" }), TODAY).kind, "overdue");
    assert.equal(core.isDueSoon(vuln({ dueDate: "2026-12-01" }), TODAY), false);
  });
});

describe("search and presets", () => {
  it("searches CVE, vendor, product, name, and description case-insensitively", () => {
    const item = SAMPLE.vulnerabilities[1];
    assert.equal(core.matchesSearch(item, "cve-2026-1002"), true);
    assert.equal(core.matchesSearch(item, "EXCHANGE"), true);
    assert.equal(core.matchesSearch(item, "remote code"), true);
    assert.equal(core.matchesSearch(item, "log4j"), false);
    assert.equal(core.matchesSearch(item, "   "), true);
  });

  it("matches Microsoft / Windows preset terms on vendor or product", () => {
    assert.equal(core.matchesMicrosoft(vuln({ vendorProject: "Microsoft", product: "Windows" })), true);
    assert.equal(core.matchesMicrosoft(vuln({ vendorProject: "Other", product: "SharePoint Server" })), true);
    assert.equal(core.matchesMicrosoft(vuln({ vendorProject: "Other", product: "Azure Arc" })), true);
    assert.equal(core.matchesMicrosoft(vuln({ vendorProject: "Other", product: "Entra ID" })), true);
    assert.equal(core.matchesMicrosoft(vuln({ vendorProject: "Other", product: "Teams Rooms" })), true);
    assert.equal(core.matchesMicrosoft(vuln({ vendorProject: "Other", product: "Microsoft Edge" })), true);
    assert.equal(core.matchesMicrosoft(vuln({ vendorProject: "Cisco", product: "ASA" })), false);
  });

  it("filters known ransomware, last 30 days, and due soon independently", () => {
    const ransomware = core.filterVulnerabilities(SAMPLE.vulnerabilities, {
      preset: "ransomware",
      today: TODAY,
    });
    assert.deepEqual(
      ransomware.map((item) => item.cveID).sort(),
      ["CVE-2024-3000", "CVE-2026-1001", "CVE-2026-1003"]
    );

    const last30 = core.filterVulnerabilities(SAMPLE.vulnerabilities, {
      preset: "last30",
      today: TODAY,
    });
    assert.deepEqual(
      last30.map((item) => item.cveID).sort(),
      ["CVE-2025-2001", "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1004"]
    );

    const dueSoon = core.filterVulnerabilities(SAMPLE.vulnerabilities, {
      preset: "dueSoon",
      today: TODAY,
    });
    assert.deepEqual(
      dueSoon.map((item) => item.cveID).sort(),
      ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1004"]
    );
  });

  it("combines search, preset, and vendor filters", () => {
    const results = core.queryCatalog(SAMPLE, {
      query: "windows",
      preset: "microsoft",
      vendor: "Microsoft",
      sort: "cve",
      today: TODAY,
    });
    assert.deepEqual(
      results.map((item) => item.cveID),
      ["CVE-2026-1001"]
    );
  });
});

describe("sorting, vendors, and pagination", () => {
  it("sorts by newest added, due date, and CVE ID", () => {
    const newest = core.sortVulnerabilities(SAMPLE.vulnerabilities, "newest");
    assert.equal(newest[0].cveID, "CVE-2026-1001");
    assert.equal(newest[newest.length - 1].cveID, "CVE-2024-3000");

    const due = core.sortVulnerabilities(SAMPLE.vulnerabilities, "due");
    assert.equal(due[0].cveID, "CVE-2024-3000");
    assert.equal(due[1].cveID, "CVE-2026-1003");

    const cve = core.sortVulnerabilities(SAMPLE.vulnerabilities, "cve");
    assert.equal(cve[0].cveID, "CVE-2024-3000");
    assert.equal(cve[cve.length - 1].cveID, "CVE-2026-1004");
  });

  it("ranks vendors by count then name", () => {
    const vendors = core.vendorCounts(SAMPLE.vulnerabilities);
    assert.equal(vendors[0].name, "Microsoft");
    assert.equal(vendors[0].count, 2);
    assert.ok(vendors.some((item) => item.name === "Cisco" && item.count === 1));
  });

  it("paginates in chunks of 50 by default", () => {
    const many = Array.from({ length: 120 }, (_, i) => vuln({ cveID: "CVE-2026-" + String(i).padStart(4, "0") }));
    const first = core.paginate(many);
    assert.equal(first.shown, 50);
    assert.equal(first.hasMore, true);
    const second = core.paginate(many, 100);
    assert.equal(second.shown, 100);
    const last = core.paginate(many, 150);
    assert.equal(last.shown, 120);
    assert.equal(last.hasMore, false);
  });
});

describe("stats and ticket summaries", () => {
  it("computes KPI totals from catalog metadata and dates", () => {
    const stats = core.computeStats(SAMPLE, TODAY);
    assert.equal(stats.total, 6);
    assert.equal(stats.addedLast7, 3);
    assert.equal(stats.addedLast30, 4);
    assert.equal(stats.ransomware, 3);
    assert.equal(stats.catalogVersion, "2026.12.22");
    assert.equal(stats.dateReleased, "2026-12-22T17:44:22.387Z");
  });

  it("formats a plain-text ticket summary with NVD link", () => {
    const text = core.formatTicketSummary(SAMPLE.vulnerabilities[0]);
    assert.match(text, /^CVE-2026-1001$/m);
    assert.match(text, /^Vendor: Microsoft$/m);
    assert.match(text, /^Product: Windows$/m);
    assert.match(text, /^Known Ransomware Use: Known$/m);
    assert.match(text, /https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-2026-1001/);
    assert.match(text, /Required Action:/);
    assert.match(text, /Windows kernel privilege issue/);
  });

  it("builds NVD URLs from CVE IDs", () => {
    assert.equal(
      core.nvdUrl("CVE-2026-1001"),
      "https://nvd.nist.gov/vuln/detail/CVE-2026-1001"
    );
  });
});

describe("URL query params", () => {
  it("parses q and preset and ignores unknown values", () => {
    assert.deepEqual(core.parseQueryParams("?q=exchange&preset=microsoft"), {
      query: "exchange",
      preset: "microsoft",
      vendor: "all",
      sort: "newest",
    });
    assert.equal(core.parseQueryParams("?preset=nope").preset, "all");
    assert.equal(core.parseQueryParams("").query, "");
  });

  it("serializes only non-default state", () => {
    assert.equal(core.buildQueryParams({ query: "", preset: "all", vendor: "all", sort: "newest" }), "");
    assert.equal(
      core.buildQueryParams({ query: "CVE-2026", preset: "ransomware", vendor: "all", sort: "newest" }),
      "?q=CVE-2026&preset=ransomware"
    );
    assert.equal(
      core.buildQueryParams({ query: "", preset: "all", vendor: "Cisco", sort: "due" }),
      "?vendor=Cisco&sort=due"
    );
  });
});
