#!/usr/bin/env node
/* Catalog currency check for deadramp-base.
 *
 * The catalog is a snapshot of the DeadRamp registry (forks.json),
 * itself harvested from the FedRAMP Marketplace. This tool makes
 * the snapshot's age explicit and testable instead of letting the
 * catalog read as current by default:
 *
 *   node tools/catalog-currency.js [--as-of YYYY-MM-DD]
 *                                  [--marketplace-updated YYYY-MM-DD]
 *                                  [--max-age-days N] [--strict]
 *
 * Checks (always): currency metadata present, snapshot date
 * parseable and not in the future, stated counts match the arrays.
 * Report: snapshot date, age in days, and, when the caller supplies
 * the Marketplace "data last updated" date they observed, whether
 * the Marketplace is newer than the snapshot. --strict exits 1
 * when the snapshot is older than --max-age-days (default 30) or
 * older than the supplied Marketplace date. Without --strict a
 * stale snapshot is reported as STALE and exits 0: staleness is a
 * labeled state, not a build failure, until a re-harvest lands.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const REPO = path.resolve(__dirname, '..');
function arg(name, fallback) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
const strict = process.argv.includes('--strict');
const asOf = arg('as-of', new Date().toISOString().slice(0, 10));
const marketplaceUpdated = arg('marketplace-updated', null);
const maxAgeDays = Number(arg('max-age-days', '30'));
let failures = 0;
function check(name, cond, detail) {
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${detail ? ' (' + detail + ')' : ''}`);
  if (!cond) failures++;
}
const cat = JSON.parse(fs.readFileSync(
  path.join(REPO, 'data', 'base-catalog.json'), 'utf8'));
const cur = (cat.meta && cat.meta.currency) || {};
check('currency metadata present', !!cat.meta.currency);
check('source file named', cur.sourceFile === 'forks.json',
  `sourceFile=${cur.sourceFile}`);
check('source entries match offerings',
  cur.sourceEntries === cat.meta.offerings,
  `sourceEntries=${cur.sourceEntries} offerings=${cat.meta.offerings}`);
check('vendors array matches stated count',
  cat.vendors.length === cat.meta.vendors);
check('districts array matches stated count',
  cat.districts.length === cat.meta.districts);
const snap = Date.parse(cur.sourceSnapshotDate + 'T00:00:00Z');
const asOfMs = Date.parse(asOf + 'T00:00:00Z');
check('snapshot date parseable', Number.isFinite(snap),
  `sourceSnapshotDate=${cur.sourceSnapshotDate}`);
check('snapshot date not in the future', snap <= asOfMs,
  `snapshot=${cur.sourceSnapshotDate} asOf=${asOf}`);
const ageDays = Math.floor((asOfMs - snap) / 86400000);
console.log(`catalog snapshot: ${cur.sourceSnapshotDate} ` +
  `(${cur.sourceEntries} offerings, ${cat.meta.vendors} vendors, ` +
  `${cat.meta.districts} districts), age ${ageDays} days as of ${asOf}`);
let stale = ageDays > maxAgeDays;
if (marketplaceUpdated) {
  const mkt = Date.parse(marketplaceUpdated + 'T00:00:00Z');
  check('marketplace date parseable', Number.isFinite(mkt),
    `marketplaceUpdated=${marketplaceUpdated}`);
  const behind = Math.floor((mkt - snap) / 86400000);
  console.log(`marketplace data last updated: ${marketplaceUpdated}` +
    ` (snapshot is ${behind} days behind it)`);
  if (behind > 0) stale = true;
}
console.log(stale
  ? `STALE: snapshot exceeds ${maxAgeDays}-day currency window` +
    (marketplaceUpdated ? ' or predates the Marketplace update' : '') +
    '; re-harvest required before claiming current Marketplace fidelity'
  : 'CURRENT: snapshot inside the currency window');
if (failures) { console.log(`${failures} FAILURES`); process.exit(1); }
if (strict && stale) process.exit(1);
console.log('ALL CURRENCY CHECKS PASSED');
