// Tests for reference/intel/: the threat-feed request gate, the connector,
// the weekly brief and the calibration format (PLAN.md §4.1, D30).
// Everything here runs on the synthetic feed in reference/intel/sample.mjs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  planPull, planBrief, planCalibration, checkRequest, checkRedirect,
  REFUSED_PARAMS, REFUSED_PATHS, MAX_PAGES, FEED_HOST, KEV_HOST, KEV_PATH,
} from '../reference/intel/requests.mjs';
import { normalizeEntry, freshness, fetchPlan, STORED_FIELDS } from '../reference/intel/connector.mjs';
import { briefData, renderBrief, isoWeek, safe } from '../reference/intel/brief.mjs';
import { validateCalibration, EXAMPLE } from '../reference/intel/calibration.mjs';
import { SAMPLE_NOW, SENTINEL, sampleFetch, sampleResults, samplePull } from '../reference/intel/sample.mjs';

const NOW = SAMPLE_NOW;
const F = `https://${FEED_HOST}`;
const refused = (url, opts, re) => {
  const r = checkRequest(url, { now: NOW, ...opts });
  assert.equal(r.ok, false, `expected a refusal for ${url}`);
  if (re) assert.match(r.reason, re);
};

test('builders take nothing about an estate: no argument but a clock', () => {
  assert.equal(planPull.length, 0);
  assert.ok(planBrief.length <= 1);
  assert.equal(planCalibration.length, 0);
  // Whatever is passed, the plan is the same set of URLs.
  assert.deepEqual(planPull('acme-corp', { pkg: 'secret' }), planPull());
});

test('every planned request passes its own gate', () => {
  for (const [set, plan] of [['PULL', planPull()], ['BRIEF', planBrief(NOW)], ['CALIBRATION', planCalibration()]]) {
    assert.ok(plan.length > 0, set);
    for (const q of plan) assert.deepEqual(checkRequest(q.url, { set, now: NOW }), { ok: true }, `${set} ${q.url}`);
  }
});

test('the gate refuses anything but a GET over https to an allow-listed host', () => {
  const ok = planPull()[0].url;
  refused(ok, { set: 'PULL', method: 'POST' }, /never used/);
  refused(ok.replace('https:', 'http:'), { set: 'PULL' }, /https/);
  refused(ok.replace(FEED_HOST, 'cve.now.example.org'), { set: 'PULL' }, /allow table/);
  refused(ok.replace(FEED_HOST, `user:pw@${FEED_HOST}`), { set: 'PULL' }, /credentials/);
  refused(`${ok}#x`, { set: 'PULL' }, /fragment/);
  refused(ok, { set: 'NOPE' }, /unknown request set/);
  refused('not a url', { set: 'PULL' }, /not a URL/);
});

test('paths that take an estate, and per-id lookups, are never called', () => {
  for (const p of REFUSED_PATHS) refused(`${F}${p}`, { set: 'PULL' }, /never called/);
  refused(`${F}/api/v1/check/anything`, { set: 'PULL' }, /never called/);
  refused(`${F}/api/v1/entries/CVE-2099-1001`, { set: 'PULL' }, /per-id/);
  refused(`${F}/api/v1/cves/CVE-2099-1001`, { set: 'BRIEF' }, /per-id/);
});

test('each refused parameter is refused on every path, and unknown ones too', () => {
  const base = `${F}/api/v1/entries?limit=200`;
  for (const k of REFUSED_PARAMS) refused(`${base}&${k}=x`, { set: 'PULL' }, /never sent/);
  refused(`${base}&color=blue`, { set: 'PULL' }, /not allowed/);
  refused(`${base}&limit=200`, { set: 'PULL' }, /repeated/);
  refused(`${F}/api/v1/entries?limit=500`, { set: 'PULL' }, /value/);
  refused(`${F}/api/v1/entries?limit=200&since=2099-03-10`, { set: 'PULL' }, /not allowed/);
});

test('since only in the brief, and only within the last week', () => {
  const brief = planBrief(NOW).find((q) => q.url.includes('since='));
  assert.ok(brief, 'the brief asks for the week');
  const u = new URL(brief.url);
  u.searchParams.set('since', '2099-02-01');
  refused(u.toString(), { set: 'BRIEF' }, /last 7 days/);
  u.searchParams.set('since', '2099-04-01');
  refused(u.toString(), { set: 'BRIEF' }, /last 7 days/);
});

test('two pages at most, and the cursor only on the second', () => {
  const paged = planPull().find((q) => q.paged);
  const u = new URL(paged.url);
  refused(u.toString(), { set: 'PULL', page: MAX_PAGES + 1 }, /keyless depth/);
  refused(u.toString(), { set: 'PULL', page: 2 }, /cursor/);
  u.searchParams.set('cursor', 'abc');
  assert.deepEqual(checkRequest(u.toString(), { set: 'PULL', page: 2, now: NOW }), { ok: true });
  refused(u.toString(), { set: 'PULL', page: 1 }, /cursor/);
});

test('CISA: only the catalogue, with no query, and not for calibration', () => {
  const kev = `https://${KEV_HOST}${KEV_PATH}`;
  assert.deepEqual(checkRequest(kev, { set: 'PULL', now: NOW }), { ok: true });
  refused(`${kev}?vendor=x`, { set: 'PULL' }, /CISA/);
  refused(`https://${KEV_HOST}/search`, { set: 'PULL' }, /CISA/);
  refused(kev, { set: 'CALIBRATION' }, /CISA/);
});

test('redirects go only to the feed or a recorded CDN host, over https', () => {
  const from = `${F}/api/v1/status`;
  assert.equal(checkRedirect('/api/v1/status?x', { from }).ok, true);
  assert.equal(checkRedirect('https://cdn.example.net/a', { from }).ok, false);
  assert.equal(checkRedirect('https://cdn.example.net/a', { from, cdnHosts: ['cdn.example.net'] }).ok, true);
  assert.equal(checkRedirect('http://cve.now/a', { from }).ok, false);
});

test('fetchPlan never follows a redirect that fails the gate', async () => {
  const fake = (location) => async (url) => (url.includes('/status')
    ? { status: 302, headers: new Headers(location ? { location } : {}), text: async () => '' }
    : { status: 200, headers: new Headers(), text: async () => '{}' });
  const plan = [{ url: `${F}/api/v1/status`, paged: false }];
  for (const loc of ['https://evil.example.org/x', `${F}/api/v1/check?pkg=x`, null]) {
    const calls = [];
    const f = fake(loc);
    const [r] = await fetchPlan(plan, { set: 'PULL', now: NOW, fetch: async (u, i) => { calls.push(u); return f(u, i); } });
    assert.equal(r.ok, false, String(loc));
    assert.equal(calls.length, 1, `followed ${loc}`);
  }
});

test('the connector stops at two pages and says so', async () => {
  const log = [];
  const results = await samplePull(log);
  assert.ok(log.every((c) => c.method === 'GET'));
  assert.ok(!log.some((c) => /page3/.test(c.url)), 'never asks for a third page');
  const kev = results.find((r) => r.url.includes('filter=kev'));
  assert.equal(kev.pages, 2);
  assert.equal(kev.complete, false);
  for (const r of results) for (const c of log) assert.equal(checkRequest(c.url, { set: 'PULL', page: /cursor=/.test(c.url) ? 2 : 1, now: NOW }).ok, true, c.url);
});

test('a 401 past the keyless depth is a gap, not a failure; 429 is an error', async () => {
  const plan = [{ url: planPull().find((q) => q.paged).url, paged: true }];
  const mk = (status, extra = {}) => async () => ({ status, headers: new Headers(extra), text: async () => '{}' });
  const [gap] = await fetchPlan(plan, { set: 'PULL', now: NOW, fetch: mk(401) });
  assert.equal(gap.ok, true);
  assert.equal(gap.complete, false);
  const [rate] = await fetchPlan(plan, { set: 'PULL', now: NOW, fetch: mk(429, { 'retry-after': '30; <script>' }) });
  assert.equal(rate.ok, false);
  assert.match(rate.error, /retry after 30s/);
});

test('the normalizer keeps structured fields only', () => {
  const rec = normalizeEntry({
    id: 'CVE-2099-9', summary: SENTINEL, description: SENTINEL, extra: SENTINEL,
    references: [{ url: 'https://ok.example.org/a', role: 'record' }, { url: 'http://no.example.org', role: 'write-up' }, { url: 'javascript:x', role: 'exploit' }],
  }, { connector: 't', fetchedAt: NOW.toISOString(), sha256: 'x', url: 'u' });
  assert.ok(!JSON.stringify(rec).includes(SENTINEL));
  for (const k of Object.keys(rec)) assert.ok(STORED_FIELDS.includes(k) || k === 'provenance', k);
  assert.deepEqual(rec.references.map((r) => r.url), ['https://ok.example.org/a']);
  assert.equal(rec.provenance.record, 'https://ok.example.org/a');
  assert.equal(normalizeEntry({ summary: 'no id' }, {}), null);
});

test('freshness: old data or a stale header marks the source stale', () => {
  assert.equal(freshness({ freshness: { updatedAt: '2099-03-15T06:00:00Z' } }, { now: NOW }).stale, false);
  assert.equal(freshness({ freshness: { updatedAt: '2099-03-12T00:00:00Z' } }, { now: NOW }).stale, true);
  assert.equal(freshness({ freshness: { updatedAt: '2099-03-15T06:00:00Z' } }, { now: NOW, staleHeaderSeconds: 200000 }).stale, true);
  assert.equal(freshness({}, { now: NOW }).stale, true, 'no date is never fresh');
});

test('the brief: template sentences, no summary text, no links, gaps named', async () => {
  const results = await sampleResults([]);
  const d = briefData(results, { now: NOW });
  const md = renderBrief(d);
  assert.ok(!md.includes(SENTINEL), 'feed text never reaches the brief');
  assert.ok(!/\]\(/.test(md), 'no markdown links');
  assert.ok(!/<[a-z]/i.test(md), 'no HTML');
  assert.ok(!md.includes('javascript:'));
  assert.match(md, new RegExp(`# Threat landscape brief, ${isoWeek(NOW)}`));
  assert.match(md, /`CVE-2099-1001`/);
  assert.ok(!md.includes('CVE-2098-0007'), 'catalogue entries outside the week are left out');
  assert.match(md, /### npm/);
  assert.match(md, /### PyPI/);
  const empty = renderBrief(briefData([], { now: NOW }));
  assert.match(empty, /An empty list is not evidence of safety/);
  assert.match(md, /## Not reached/);
  for (const line of md.split('\n')) assert.ok(!/https?:\/\//.test(line.replace(/`[^`]*`/g, '')), `bare URL: ${line}`);
});

test('safe() neutralises markup and caps length', () => {
  assert.equal(safe('Bad](javascript:x) <b>'), 'Bad?(javascript?x) ?b?');
  assert.equal(safe('see https://x.example'), 'see https?x.example');
  assert.equal(safe('npm:lodash'), 'npm:lodash');
  assert.equal(safe('x'.repeat(300), 10).length, 10);
  assert.equal(safe(undefined), '');
});

test('calibration: the example is well formed and proposes only', () => {
  assert.deepEqual(validateCalibration(EXAMPLE), []);
  const bad = structuredClone(EXAMPLE);
  bad.proposesOnly = false;
  bad.weights = { kev: 2 };
  bad.figures[0].source = 'https://elsewhere.example.org/x';
  bad.figures[1].value = 3;
  const p = validateCalibration(bad).join('\n');
  for (const re of [/proposesOnly/, /no weights/, /source/, /value out of range/]) assert.match(p, re);
});
