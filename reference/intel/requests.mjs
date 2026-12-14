// The threat-intelligence pull, as a fixed request set (PLAN.md §4.1, D30).
//
// A vulnerability feed is the one input where asking a question leaks the
// answer: a query for one package, vendor or product tells the feed's
// operator what the estate runs. So this connector never queries. It pulls
// the same fixed, estate-free requests every time, and all matching against
// the estate happens on the team's own side, after the pull.
//
// Three request sets, each a closed list:
//   PULL         what the matcher reads: the newest entries, the newest
//                known-exploited entries, early warnings, the three
//                early-warning kinds, the feed's status, and CISA's own
//                KEV catalogue (the complete known-exploited set, which the
//                feed's keyless depth cannot give).
//   BRIEF        what the weekly landscape brief reads: two 7-day rankings,
//                the week's known-exploited entries and early warnings, the
//                EPSS-crossings feed, status, and CISA's catalogue.
//   CALIBRATION  what the quarterly calibration proposal reads: three
//                365-day rankings.
//
// Every builder takes at most a clock. None takes a package, vendor,
// product, free text or a list from anywhere; a test holds them to that.
// `checkRequest` is the gate every request passes before it is sent, and it
// refuses anything not on the list: another method, path, host or
// parameter, a third page, a per-id lookup, or a plain-http URL.
//
// No dependencies. Node 18+.

export const FEED_HOST = 'cve.now';
export const KEV_HOST = 'www.cisa.gov';
export const KEV_PATH = '/sites/default/files/feeds/known_exploited_vulnerabilities.json';

/** Keyless depth: two pages of 200 per query. A third page is refused. */
export const PAGE_LIMIT = 200;
export const MAX_PAGES = 2;
/** The feed refuses `since` older than this many days without a key. */
export const SINCE_MAX_DAYS = 7;

/**
 * Parameters that are never sent, in any set: each would carry a fact about
 * the estate (or free text that could), and `version` would test a pinned
 * version server-side.
 */
export const REFUSED_PARAMS = Object.freeze(['vendor', 'name', 'ecosystem', 'tech', 'q', 'package', 'product', 'version', 'purl', 'cpe']);

/** Paths that take an estate (a lockfile or package list) and are never called. */
export const REFUSED_PATHS = Object.freeze(['/api/v1/check', '/api/v1/stacks', '/stack', '/stacks']);

export const KINDS = Object.freeze(['malicious-package', 'breach', 'ransomware']);
export const BRIEF_RANKINGS = Object.freeze(['cves-trending', 'vendors-kev']);
export const CALIBRATION_RANKINGS = Object.freeze(['vendors-kev', 'cves', 'packages']);

// Per set, per path: the parameters allowed and the values each may take.
// A function value validates; an array is the closed list of values.
const isCursor = (v) => /^[A-Za-z0-9_\-.=]{1,128}$/.test(v);
const isLimit = (v) => v === String(PAGE_LIMIT);
const isDate = (v) => /^\d{4}-\d{2}-\d{2}$/.test(v);

const TABLE = Object.freeze({
  PULL: {
    '/api/v1/status': {},
    '/api/v1/entries': { limit: isLimit, cursor: isCursor, filter: ['kev'], kind: KINDS },
    '/api/v1/early-warnings': { limit: isLimit, cursor: isCursor },
  },
  BRIEF: {
    '/api/v1/status': {},
    '/api/v1/entries': { limit: isLimit, cursor: isCursor, filter: ['kev'], kind: KINDS, since: isDate },
    '/api/v1/early-warnings': { limit: isLimit, cursor: isCursor, since: isDate },
    '/api/v1/rankings/cves-trending': { period: ['7d'] },
    '/api/v1/rankings/vendors-kev': { period: ['7d'] },
    '/epss/feed': { format: ['json'] },
  },
  CALIBRATION: {
    '/api/v1/rankings/vendors-kev': { period: ['365d'] },
    '/api/v1/rankings/cves': { period: ['365d'] },
    '/api/v1/rankings/packages': { period: ['365d'] },
  },
});
export const SETS = Object.freeze(Object.keys(TABLE));

const iso = (d) => d.toISOString().slice(0, 10);
const feed = (path, params = {}) => {
  const u = new URL(`https://${FEED_HOST}${path}`);
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  return u.toString();
};
const kev = () => `https://${KEV_HOST}${KEV_PATH}`;

/**
 * A paged query: its first-page URL and how many pages may follow (the
 * fetcher adds `cursor` from each answer, up to MAX_PAGES in all).
 */
const paged = (path, params = {}) => ({ url: feed(path, { ...params, limit: String(PAGE_LIMIT) }), paged: true });
const single = (url) => ({ url, paged: false });

/** The matcher's pull. Takes nothing: the same requests every time. */
export function planPull() {
  return [
    single(feed('/api/v1/status')),
    paged('/api/v1/entries'),
    ...KINDS.map((kind) => paged('/api/v1/entries', { kind })),
    paged('/api/v1/early-warnings'),
    paged('/api/v1/entries', { filter: 'kev' }),
    single(kev()),
  ];
}

/** The weekly brief's reads. Takes only the clock, for the 7-day `since`. */
export function planBrief(now = new Date()) {
  const since = iso(new Date(now.getTime() - SINCE_MAX_DAYS * 86400e3));
  return [
    single(feed('/api/v1/status')),
    ...BRIEF_RANKINGS.map((id) => single(feed(`/api/v1/rankings/${id}`, { period: '7d' }))),
    paged('/api/v1/entries', { filter: 'kev', since }),
    ...KINDS.map((kind) => paged('/api/v1/entries', { kind, since })),
    paged('/api/v1/early-warnings', { since }),
    single(feed('/epss/feed', { format: 'json' })),
    single(kev()),
  ];
}

/** The quarterly calibration's reads. Takes nothing. */
export function planCalibration() {
  return CALIBRATION_RANKINGS.map((id) => single(feed(`/api/v1/rankings/${id}`, { period: '365d' })));
}

/**
 * The gate. Returns { ok: true } or { ok: false, reason }. `page` is the
 * 1-based page number this request would fetch; `now` bounds `since`.
 */
export function checkRequest(url, { method = 'GET', set, page = 1, now = new Date() } = {}) {
  const no = (reason) => ({ ok: false, reason });
  if (!SETS.includes(set)) return no(`unknown request set ${String(set)}`);
  if (method !== 'GET') return no(`method ${method} is never used`);
  let u;
  try { u = new URL(url); } catch { return no('not a URL'); }
  if (u.protocol !== 'https:') return no('only https');
  if (u.username || u.password || u.port || u.hash) return no('no credentials, port or fragment in a URL');
  if (page < 1 || page > MAX_PAGES) return no(`page ${page}: the keyless depth is ${MAX_PAGES} pages`);
  if (u.hostname === KEV_HOST) {
    return u.pathname === KEV_PATH && !u.search && set !== 'CALIBRATION' && page === 1
      ? { ok: true } : no('CISA: only the KEV catalogue, one GET, no query');
  }
  if (u.hostname !== FEED_HOST) return no(`host ${u.hostname} is not on the allow table`);
  const path = u.pathname.replace(/\/+$/, '') || '/';
  if (REFUSED_PATHS.some((p) => path === p || path.startsWith(`${p}/`))) return no(`${path} takes an estate and is never called`);
  const allowed = TABLE[set][path];
  if (!allowed) {
    if (/^\/api\/v1\/(entries|cves|entities)\/[^/]+$/.test(path)) return no('no per-id lookup: it would tell the feed which ids the estate cares about');
    return no(`${path} is not in the ${set} set`);
  }
  const seen = new Set();
  for (const [k, v] of u.searchParams) {
    if (seen.has(k)) return no(`parameter ${k} repeated`);
    seen.add(k);
    if (REFUSED_PARAMS.includes(k)) return no(`parameter ${k} is never sent`);
    const rule = allowed[k];
    if (!rule) return no(`parameter ${k} is not allowed on ${path} in ${set}`);
    if (Array.isArray(rule) ? !rule.includes(v) : !rule(v)) return no(`value for ${k} is not allowed`);
  }
  if (seen.has('cursor') !== (page > 1)) return no('cursor appears exactly on the second page');
  if (seen.has('since')) {
    const days = (now.getTime() - Date.parse(`${u.searchParams.get('since')}T00:00:00Z`)) / 86400e3;
    if (!(days >= 0 && days <= SINCE_MAX_DAYS + 1)) return no(`since must fall within the last ${SINCE_MAX_DAYS} days`);
  }
  return { ok: true };
}

/** A redirect is followed only to a host the operator has recorded (e.g. the feed's CDN). */
export function checkRedirect(location, { from, cdnHosts = [] } = {}) {
  let u;
  try { u = new URL(location, from); } catch { return { ok: false, reason: 'unparseable redirect' }; }
  if (u.protocol !== 'https:') return { ok: false, reason: 'redirect to non-https' };
  if (![FEED_HOST, ...cdnHosts].includes(u.hostname)) return { ok: false, reason: `redirect to ${u.hostname}, which is not on the allow table` };
  return { ok: true };
}
