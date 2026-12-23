# CISA KEV Feed

Static browser app for CISA’s Known Exploited Vulnerabilities (KEV) catalog. Search CVEs, filter Microsoft / Windows and ransomware entries, and copy a ticket-ready summary.

Live site (after GitHub Pages is enabled): [https://error404loop.com/cisa-kev-feed/](https://error404loop.com/cisa-kev-feed/)

## What it does

- Loads the local catalog from `data/kev.json`
- Shows KPI totals: all KEVs, added in the last 7 days, added in the last 30 days, known ransomware use, catalog version, and last released date
- Instant search across CVE ID, vendor, product, vulnerability name, and short description
- Quick filters: All, Microsoft / Windows, Last 30 Days, Known Ransomware, Due Soon (Next 21 Days)
- Vendor and sort dropdowns, URL query params (`?q=...&preset=...`), and “Show more” pagination (50 cards at a time)
- Vulnerability cards with NVD links, due-date highlighting, ransomware badges, required action, and **Copy Summary**

The Microsoft / Windows filter matches vendor or product text containing Microsoft, Windows, Exchange, Office, SharePoint, Teams, Entra, Azure, or Edge.

## Run locally

No build step. Serve the folder over HTTP so the page can fetch `data/kev.json`:

```bash
python3 -m http.server 8080
```

Then open [http://localhost:8080](http://localhost:8080).

## GitHub Pages

This repository is plain HTML, CSS, JavaScript, and JSON, so GitHub Pages can serve it from `main`:

1. Open the repository **Settings**.
2. Go to **Pages**.
3. Set **Source** to **Deploy from a branch**.
4. Choose branch **main** and folder **/ (root)**.
5. Save.

`.nojekyll` is included so GitHub Pages serves the files as-is. If the user site already uses the custom domain `error404loop.com`, this project site is published at `https://error404loop.com/cisa-kev-feed/`.

## Automatic catalog refresh

`.github/workflows/refresh-kev.yml` keeps `data/kev.json` current:

- Runs every 6 hours (`cron: '0 */6 * * *'`) and on **workflow_dispatch**
- Downloads the official feed: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- Verifies the file is valid JSON with a non-empty `vulnerabilities` array
- Commits and pushes to `main` only when `data/kev.json` actually changed

The workflow needs **Settings → Actions → General → Workflow permissions** set to **Read and write permissions** so it can push catalog updates.

To refresh immediately, open **Actions → Refresh CISA KEV catalog → Run workflow**.

## Tests

Pure filtering, preset matching, date math, stats, sorting, and ticket summaries live in `js/core.js` and run in Node:

```bash
node --test tests/core.test.js
```

## Data source

Catalog data comes from CISA’s public KEV feed and is provided for convenience. Confirm details on [NVD](https://nvd.nist.gov/) and the vendor advisory before taking action. This project is not affiliated with CISA.
