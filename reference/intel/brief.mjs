// The weekly threat-landscape brief (PLAN.md §4.1, D30).
//
// A code rung with no model in it: fixed estate-free reads (planBrief), then
// template sentences over structured fields. It never quotes the feed's
// summaries (the connector drops them), never matches anything against an
// estate, and never names one. Every reference is written as code, not a
// link, because a write-up's URL can be attacker-chosen. Every string from a
// feed passes `safe`, so a package or vendor name cannot inject markup.
//
// It states what it could not read. A section that came back empty says so,
// and a query that failed or stopped early is listed under "Not reached":
// an empty list is never a clean bill.
//
// Usage: node reference/intel/brief.mjs --sample   (renders the synthetic fixture)

import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { SINCE_MAX_DAYS } from './requests.mjs';

/** Keep a feed string to plain characters; anything else becomes '?'. */
export const safe = (s, max = 120) =>
  String(s ?? '').slice(0, max).replace(/[^A-Za-z0-9 .,:;@/+()'#&=~%-]/g, '?')
    .replace(/\b([a-z][a-z0-9+.-]*):\/*/gi, (m, scheme) => (/^(https?|javascript|data|vbscript|file)$/i.test(scheme) ? `${scheme}?` : m)).trim();
/** A URL as an inline code span, never a link. */
const code = (s) => '`' + String(s ?? '').replace(/[`\r\n]/g, '').slice(0, 300) + '`';

/** ISO-8601 week label, e.g. 2026-W50. */
export function isoWeek(d) {
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const day = t.getUTCDay() || 7;
  t.setUTCDate(t.getUTCDate() + 4 - day);
  const y = t.getUTCFullYear();
  const w = Math.ceil(((t - Date.UTC(y, 0, 1)) / 86400e3 + 1) / 7);
  return `${y}-W${String(w).padStart(2, '0')}`;
}

const pathOf = (url) => { const u = new URL(url); u.searchParams.delete('limit'); return u.pathname + (u.search || ''); };
const find = (results, pred) => results.filter((r) => pred(new URL(r.url)));

/** Turn fetchPlan(planBrief(now)) results into the brief's sections. */
export function briefData(results, { now = new Date() } = {}) {
  const today = now.toISOString().slice(0, 10);
  const since = new Date(now.getTime() - SINCE_MAX_DAYS * 86400e3).toISOString().slice(0, 10);
  const inWindow = (d) => typeof d === 'string' && d.slice(0, 10) >= since && d.slice(0, 10) <= today;

  const status = find(results, (u) => u.pathname === '/api/v1/status')[0];
  const catalog = find(results, (u) => u.hostname === 'www.cisa.gov')[0];
  const kevFeed = find(results, (u) => u.pathname === '/api/v1/entries' && u.searchParams.get('filter') === 'kev')[0];

  const kev = new Map();
  for (const r of catalog?.records ?? []) if (inWindow(r.kevAdded)) kev.set(r.id, r);
  for (const r of kevFeed?.records ?? []) if (!kev.has(r.id) && inWindow(r.published)) kev.set(r.id, r);
  const kevAdditions = [...kev.values()].sort((a, b) => (b.kevAdded ?? '').localeCompare(a.kevAdded ?? '') || a.id.localeCompare(b.id));

  const ranking = (id) => find(results, (u) => u.pathname === `/api/v1/rankings/${id}`)[0]?.rows ?? [];

  const warnings = new Map();
  for (const r of find(results, (u) => u.pathname === '/api/v1/early-warnings' || (u.pathname === '/api/v1/entries' && u.searchParams.has('kind')))) {
    for (const rec of r.records) {
      if (rec.published && !inWindow(rec.published)) continue;
      const eco = rec.ecosystem ?? rec.affected?.[0]?.ecosystem ?? 'No ecosystem given';
      if (!warnings.has(eco)) warnings.set(eco, new Map());
      warnings.get(eco).set(rec.id, rec);
    }
  }
  const earlyWarnings = [...warnings.entries()].sort(([a], [b]) => a.localeCompare(b))
    .map(([ecosystem, m]) => ({ ecosystem, items: [...m.values()].sort((a, b) => a.id.localeCompare(b.id)) }));

  const epss = find(results, (u) => u.pathname === '/epss/feed')[0]?.rows ?? [];
  const gaps = results.filter((r) => !r.ok || !r.complete).map((r) => ({ query: pathOf(r.url), why: r.ok ? 'stopped before the window ran out (keyless depth)' : r.error }));

  return {
    week: isoWeek(now), since, today,
    feed: status?.status ?? { stale: true, ageHours: null },
    catalogVersion: catalog?.catalogVersion ?? null,
    kevAdditions, trending: ranking('cves-trending'), vendorsKev: ranking('vendors-kev'), earlyWarnings, epss, gaps,
  };
}

const NONE = '- None in what was read. An empty list is not evidence of safety.';

/** Render the brief as markdown. Deterministic for the same input. */
export function renderBrief(d) {
  const L = [];
  L.push(`# Threat landscape brief, ${d.week}`, '');
  L.push(`Window: ${d.since} to ${d.today} (UTC). Built from public feeds with fixed queries. It names nothing about any estate and matches nothing against one.`, '');
  L.push(`Feed status: ${d.feed.stale ? 'stale or unknown' : 'fresh'}${d.feed.ageHours == null ? '' : `, ${d.feed.ageHours} hours old`}. CISA KEV catalogue: ${d.catalogVersion ? safe(d.catalogVersion) : 'not read'}.`, '');

  L.push('## Added to the known-exploited list this week', '');
  if (!d.kevAdditions.length) L.push(NONE);
  for (const r of d.kevAdditions) {
    const what = [safe(r.vendor), safe(r.product)].filter(Boolean).join(' ') || 'Product not given';
    const parts = [`${code(r.id)}: ${what}.`];
    if (r.kevAdded) parts.push(`Added ${safe(r.kevAdded, 10)}.`);
    if (r.kevDue) parts.push(`Federal remediation due ${safe(r.kevDue, 10)}.`);
    if (r.ransomware) parts.push('Known use in ransomware campaigns.');
    if (!r.kevAdded) parts.push("On the feed's known-exploited list, not in CISA's catalogue as read.");
    if (r.provenance?.record) parts.push(`Record: ${code(r.provenance.record)}`);
    L.push(`- ${parts.join(' ')}`);
  }
  L.push('');

  L.push('## Trending CVEs, last 7 days (most discussed first)', '');
  if (!d.trending.length) L.push(NONE);
  d.trending.slice(0, 10).forEach((r) => L.push(`- ${code(safe(r.id, 64))}${r.count == null ? '' : `, ${r.count} mentions`}.`));
  L.push('');

  L.push('## Vendors with the most known-exploited entries, last 7 days', '');
  if (!d.vendorsKev.length) L.push(NONE);
  d.vendorsKev.slice(0, 10).forEach((r) => L.push(`- ${safe(r.id)}${r.count == null ? '' : `: ${r.count}`}.`));
  L.push('');

  L.push('## Early warnings and malicious packages, by ecosystem', '');
  if (!d.earlyWarnings.length) L.push(NONE);
  for (const g of d.earlyWarnings) {
    L.push(`### ${safe(g.ecosystem, 40)}`, '');
    for (const r of g.items.slice(0, 15)) {
      const parts = [`${code(safe(r.id, 64))} (${safe(r.kind, 32)})`];
      if (r.package) parts.push(`package ${code(safe(r.package))}`);
      if (r.published) parts.push(`published ${safe(r.published, 10)}`);
      if (r.criticalReasons?.length) parts.push(`critical: ${r.criticalReasons.map((x) => safe(x, 32)).join(', ')}`);
      const ref = r.provenance?.record ?? r.references?.[0]?.url;
      L.push(`- ${parts.join(', ')}.${ref ? ` Source: ${code(ref)}` : ''}`);
    }
    if (g.items.length > 15) L.push(`- And ${g.items.length - 15} more.`);
    L.push('');
  }
  if (!d.earlyWarnings.length) L.push('');

  L.push('## EPSS crossings (exploit likelihood rose past 30%)', '');
  if (!d.epss.length) L.push(NONE);
  d.epss.slice(0, 15).forEach((r) => L.push(`- ${code(safe(r.id, 64))}: ${r.previous == null ? '?' : r.previous.toFixed(2)} to ${r.score == null ? '?' : r.score.toFixed(2)}.`));
  L.push('');

  L.push('## Not reached', '');
  if (!d.gaps.length) L.push('- Every query returned in full.');
  for (const g of d.gaps) L.push(`- ${code(g.query)}: ${safe(g.why, 160)}.`);
  L.push('', 'Generated by the reference brief generator. Feed summaries are never quoted; cite each record\'s own source.');
  return L.join('\n') + '\n';
}

// ---- CLI: render the synthetic sample
const isMain = process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
if (isMain && process.argv.includes('--sample')) {
  const { sampleResults, SAMPLE_NOW } = await import('./sample.mjs');
  process.stdout.write(renderBrief(briefData(await sampleResults(), { now: SAMPLE_NOW })));
}
