// The threat-intelligence connector: fetch a fixed plan, keep only the
// structured fields, record provenance and freshness (PLAN.md §4.1, D30).
//
// It never decides what to ask: plans come from requests.mjs and every
// request, page and redirect passes that file's gate first. It never trusts
// what comes back: the feed's summaries are model-written prose, so they are
// dropped at the boundary and nothing downstream can quote them; a reference
// URL that is not https is dropped; a record keeps its own upstream link so a
// reader cites the source, not the feed.
//
// An empty answer is never evidence of safety. A query that failed, was
// refused, or reached only part of its window says so in its result, and the
// report built on it states the gap instead of a clean result.
//
// `fetch` is injected, so the tests run with no network. Node 18+.

import { createHash } from 'node:crypto';
import { checkRequest, checkRedirect, MAX_PAGES } from './requests.mjs';

export const CONNECTOR = 'threat-feed';
export const VERSION = '0.1.0';

/** A status answer older than this marks the source stale. */
export const STALE_AFTER_HOURS = 36;

const sha256 = (s) => createHash('sha256').update(s).digest('hex');

/** The only fields a stored record may carry. Anything else is dropped. */
export const STORED_FIELDS = Object.freeze([
  'id', 'kind', 'published', 'kev', 'kevDue', 'cvss', 'epss', 'criticalReasons',
  'ssvc', 'fixStatus', 'affected', 'references', 'ecosystem', 'package', 'vendor', 'product',
]);
export const REFERENCE_ROLES = Object.freeze(['vendor', 'record', 'kev', 'exploit', 'write-up']);

const num = (v) => {
  const n = typeof v === 'object' && v !== null ? v.score ?? v.value : v;
  return typeof n === 'number' && Number.isFinite(n) ? n : null;
};
const str = (v, max = 128) => (typeof v === 'string' && v.length <= max ? v : null);
const https = (v) => {
  if (typeof v !== 'string' || v.length > 2048) return null;
  try { return new URL(v).protocol === 'https:' ? v : null; } catch { return null; }
};

/**
 * One feed entry to a stored record. The input shape is the feed's
 * documented one as far as it is known (critical {value, reasons}, SSVC,
 * role-tagged references, fixStatus); a deployment confirms it against a
 * recorded sample before trusting a field. Unknown or malformed fields
 * become null, never a guess.
 */
export function normalizeEntry(raw, provenance) {
  if (!raw || typeof raw !== 'object') return null;
  const id = str(raw.id ?? raw.cve ?? raw.cveId, 64);
  if (!id) return null;
  const kev = raw.kev && typeof raw.kev === 'object' ? raw.kev : null;
  const references = (Array.isArray(raw.references) ? raw.references : [])
    .map((r) => ({ url: https(r?.url), role: REFERENCE_ROLES.includes(r?.role) ? r.role : 'other' }))
    .filter((r) => r.url);
  const record = references.find((r) => r.role === 'record')?.url ?? null;
  const out = {
    id,
    kind: str(raw.kind, 32) ?? 'cve',
    published: str(raw.published, 32),
    kev: Boolean(kev ?? raw.kev === true),
    kevDue: str(kev?.dueDate ?? kev?.due, 32),
    cvss: num(raw.cvss),
    epss: num(raw.epss),
    criticalReasons: Array.isArray(raw.critical?.reasons) ? raw.critical.reasons.filter((r) => str(r, 64)).slice(0, 8) : [],
    ssvc: raw.ssvc && typeof raw.ssvc === 'object'
      ? Object.fromEntries(Object.entries(raw.ssvc).filter(([k, v]) => str(k, 32) && str(v, 32)).slice(0, 8)) : null,
    fixStatus: str(raw.fixStatus, 32),
    affected: (Array.isArray(raw.affected) ? raw.affected : []).slice(0, 32).map((a) => ({
      ecosystem: str(a?.ecosystem, 32), package: str(a?.package ?? a?.name), range: str(a?.range, 128),
    })).filter((a) => a.package && a.range),
    references,
    ecosystem: str(raw.ecosystem, 32),
    package: str(raw.package),
    vendor: str(raw.vendor),
    product: str(raw.product),
    provenance: { ...provenance, record },
  };
  return out;
}

/** CISA's KEV catalogue entry to the same stored shape (CISA's own field names). */
export function normalizeKevCatalogEntry(raw, provenance) {
  const id = str(raw?.cveID, 64);
  if (!id) return null;
  return {
    id, kind: 'cve', published: null, kev: true, kevDue: str(raw.dueDate, 32), kevAdded: str(raw.dateAdded, 32),
    ransomware: raw.knownRansomwareCampaignUse === 'Known',
    cvss: null, epss: null, criticalReasons: ['kev'], ssvc: null, fixStatus: null, affected: [], references: [],
    ecosystem: null, package: null, vendor: str(raw.vendorProject), product: str(raw.product),
    provenance: { ...provenance, record: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}` },
  };
}

/** Freshness from the feed's status answer (or its stale header). */
export function freshness(status, { now = new Date(), staleHeaderSeconds = null } = {}) {
  const at = Date.parse(status?.freshness?.updatedAt ?? status?.freshness?.lastUpdated ?? '');
  const ageH = Number.isFinite(at) ? (now.getTime() - at) / 36e5 : null;
  const headerH = typeof staleHeaderSeconds === 'number' ? staleHeaderSeconds / 3600 : null;
  const worst = Math.max(ageH ?? Infinity, headerH ?? -Infinity);
  return { ageHours: Number.isFinite(worst) ? Math.round(worst * 10) / 10 : null, stale: !(worst <= STALE_AFTER_HOURS) };
}

const entriesOf = (body) => (Array.isArray(body) ? body : body?.entries ?? body?.data ?? body?.items ?? []);
const nextCursor = (body) => (body && !Array.isArray(body) ? body.nextCursor ?? body.next_cursor ?? body.cursor?.next ?? null : null);

/**
 * Fetch one plan. Returns one result per planned query:
 *   { url, ok, error?, pages, records, oldestPublished, complete }
 * `complete` is false when a query stopped before its window ran out, so
 * the caller states the stretch it did not reach.
 */
export async function fetchPlan(plan, { set, fetch, now = new Date(), cdnHosts = [] } = {}) {
  if (typeof fetch !== 'function') throw new Error('fetch must be injected');
  const results = [];
  for (const q of plan) {
    const r = { url: q.url, ok: true, pages: 0, records: [], oldestPublished: null, complete: true };
    let url = q.url;
    for (let page = 1; page <= (q.paged ? MAX_PAGES : 1); page++) {
      const gate = checkRequest(url, { set, page, now });
      if (!gate.ok) { Object.assign(r, { ok: false, error: `refused: ${gate.reason}`, complete: false }); break; }
      let res;
      try { res = await fetch(url, { method: 'GET', redirect: 'manual', headers: { accept: 'application/json' } }); }
      catch (e) { Object.assign(r, { ok: false, error: `network: ${e.message}`, complete: false }); break; }
      if (res.status >= 300 && res.status < 400) {
        const to = res.headers.get('location');
        let ok = to ? checkRedirect(to, { from: url, cdnHosts }) : { ok: false, reason: 'redirect with no location' };
        // A redirect that stays on the feed's own host must still pass the gate.
        if (ok.ok && new URL(to, url).hostname === new URL(url).hostname) ok = checkRequest(new URL(to, url).toString(), { set, page, now });
        if (!ok.ok) { Object.assign(r, { ok: false, error: `refused: ${ok.reason}`, complete: false }); break; }
        try { res = await fetch(new URL(to, url).toString(), { method: 'GET', redirect: 'error', headers: { accept: 'application/json' } }); }
        catch (e) { Object.assign(r, { ok: false, error: `network: ${e.message}`, complete: false }); break; }
      }
      if (res.status === 429) { Object.assign(r, { ok: false, error: `rate limited (retry after ${(res.headers.get('retry-after') ?? '').replace(/[^0-9]/g, '').slice(0, 6) || '?'}s)`, complete: false }); break; }
      if (res.status === 401) { r.complete = false; break; } // past the keyless depth: a gap, not an error
      if (res.status !== 200) { Object.assign(r, { ok: false, error: `HTTP ${res.status}`, complete: false }); break; }
      const text = await res.text();
      let body;
      try { body = JSON.parse(text); } catch { Object.assign(r, { ok: false, error: 'not JSON', complete: false }); break; }
      const provenance = { connector: `${CONNECTOR}@${VERSION}`, fetchedAt: now.toISOString(), sha256: sha256(text), url };
      r.pages = page;
      if (url.includes(`/sites/default/files/feeds/`)) {
        r.records.push(...(body?.vulnerabilities ?? []).map((v) => normalizeKevCatalogEntry(v, provenance)).filter(Boolean));
        r.catalogVersion = str(body?.catalogVersion, 32);
      } else if (url.includes('/api/v1/status')) {
        r.status = freshness(body, { now, staleHeaderSeconds: Number(res.headers.get('x-cve-now-stale')) || null });
      } else if (url.includes('/rankings/') || url.includes('/epss/feed')) {
        r.rows = (Array.isArray(body) ? body : body?.rows ?? body?.items ?? body?.entries ?? []).slice(0, 200)
          .map((x) => ({ id: str(x?.id ?? x?.name ?? x?.vendor ?? x?.cve, 128), count: num(x?.count), score: num(x?.score ?? x?.epss), previous: num(x?.previous ?? x?.epss_previous) }))
          .filter((x) => x.id);
        r.provenance = provenance;
      } else {
        const recs = entriesOf(body).map((e) => normalizeEntry(e, provenance)).filter(Boolean);
        r.records.push(...recs);
        for (const x of recs) if (x.published && (!r.oldestPublished || x.published < r.oldestPublished)) r.oldestPublished = x.published;
      }
      const next = q.paged ? nextCursor(body) : null;
      if (!next) break;
      if (page === MAX_PAGES) { r.complete = false; break; }
      const u = new URL(q.url); u.searchParams.set('cursor', next); url = u.toString();
    }
    results.push(r);
  }
  return results;
}
