// The quarterly calibration proposal: its format and its checks (PLAN.md
// §4.1, D30).
//
// A calibration file holds public base rates (how often a finding of a
// given kind or ecosystem turns out to be exploited), each with the ranking
// URL it came from and when it was fetched. It PROPOSES and never applies:
// no weight in §7 changes because a file exists. A person adopts a figure by
// a reviewed change to PLAN.md §7 and engine.mjs, in a change of its own.
//
// Nothing in it is about any estate, so it is public by default.

export const CALIBRATION_VERSION = 1;
export const METRICS = Object.freeze(['kev_share', 'exploited_share', 'malicious_share', 'count']);
const QUARTER = /^\d{4}-Q[1-4]$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const SOURCE = /^https:\/\/cve\.now\/api\/v1\/rankings\/(vendors-kev|cves|packages)\?period=365d$/;

/** Returns a list of problems; an empty list means the file is well formed. */
export function validateCalibration(c) {
  const p = [];
  if (!c || typeof c !== 'object') return ['not an object'];
  if (c.version !== CALIBRATION_VERSION) p.push(`version must be ${CALIBRATION_VERSION}`);
  if (!QUARTER.test(c.quarter ?? '')) p.push('quarter must look like 2027-Q1');
  if (c.proposesOnly !== true) p.push('proposesOnly must be true: a calibration file never applies a weight');
  if ('weights' in c || 'apply' in c) p.push('a calibration file carries no weights and no apply step');
  if (!Array.isArray(c.figures) || !c.figures.length) p.push('figures must be a non-empty list');
  for (const [i, f] of (c.figures ?? []).entries()) {
    const at = `figures[${i}]`;
    if (!(f && typeof f === 'object')) { p.push(`${at} is not an object`); continue; }
    if (!(typeof f.scope === 'string' && /^(ecosystem|kind):[A-Za-z0-9 ._-]{1,40}$/.test(f.scope))) p.push(`${at}.scope must be ecosystem:<name> or kind:<name>`);
    if (!METRICS.includes(f.metric)) p.push(`${at}.metric must be one of ${METRICS.join(', ')}`);
    if (!(typeof f.value === 'number' && Number.isFinite(f.value) && f.value >= 0 && (f.metric === 'count' || f.value <= 1))) p.push(`${at}.value out of range`);
    if (!SOURCE.test(f.source ?? '')) p.push(`${at}.source must be the 365-day ranking URL it came from`);
    if (!ISO.test(f.fetchedAt ?? '')) p.push(`${at}.fetchedAt must be an ISO UTC timestamp`);
    for (const k of Object.keys(f)) if (!['scope', 'metric', 'value', 'source', 'fetchedAt', 'note'].includes(k)) p.push(`${at} has unknown field ${k}`);
    if ('note' in f && !(typeof f.note === 'string' && f.note.length <= 200)) p.push(`${at}.note must be a short string`);
  }
  return p;
}

/** A synthetic example in the format. Its numbers are invented. */
export const EXAMPLE = Object.freeze({
  version: 1,
  quarter: '2099-Q1',
  proposesOnly: true,
  figures: [
    { scope: 'ecosystem:npm', metric: 'malicious_share', value: 0.02, source: 'https://cve.now/api/v1/rankings/packages?period=365d', fetchedAt: '2099-03-31T00:00:00Z', note: 'Invented for the format example.' },
    { scope: 'kind:cve', metric: 'kev_share', value: 0.01, source: 'https://cve.now/api/v1/rankings/cves?period=365d', fetchedAt: '2099-03-31T00:00:00Z' },
  ],
});
