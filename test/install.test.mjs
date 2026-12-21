import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { readFileSync } from 'node:fs';

const origin = 'https://store.example';
const sdk = 'https://maskbreak.com/assets/sentinel.js';
const page = '<html><body><form method="post" class="store" action="/api/register?from=home"></form>'
  + '<form method="post" action="https://other.example/api/register"></form><form method="get" action="/api/register"></form></body></html>';
const csp = "script-src 'self' https://maskbreak.com";

async function setup(t, overrides = {}, html = page, evaluate = () => Response.json({status: 'success', decision: 'block', risk_score: 80})) {
  const calls = [];
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: ['index.mjs', 'worker.mjs', 'panel.mjs'].map(path => ({ type: 'ESModule', path, contents: readFileSync(new URL('../src/' + path, import.meta.url), 'utf8') })),
    compatibilityDate: '2026-07-01',
    bindings: { MASKBREAK_API_KEY: 'sk_live_localfixture', FORM_PATH: '/signup', SUBMIT_PATH: '/api/register', ...overrides },
    outboundService: async request => {
      const body = await request.text();
      calls.push({ url: request.url, body, auth: request.headers.get('authorization') });
      if (request.url === 'https://maskbreak.com/v1/evaluate') {
        return evaluate();
      }
      if (request.method === 'POST') return new Response('registered', { status: 201, headers:{'Set-Cookie':'session=test'} });
      return new Response(html, {headers:{'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':csp,'ETag':'"origin"'}});
    }
  }));
  t.after(() => mf.dispose());
  return { calls, get: (path, init) => mf.dispatchFetch(origin + path, init) };
}

test('injects the SDK once, marks only the protected POST, and preserves the origin CSP', async t => {
  const { get, calls } = await setup(t);
  const response = await get('/signup?from=home');
  const html = await response.text();
  assert.equal(response.headers.get('content-security-policy'), csp);
  assert.equal(response.headers.get('etag'), null);
  assert.equal(html.split(sdk).length - 1, 1);
  assert.equal(html.split('monocle-enriched').length - 1, 1);
  assert.match(html, /class="store monocle-enriched"/);
  assert.doesNotMatch(html, /data-maskbreak-wait/);
  assert.deepEqual(calls.map(c => c.url), [origin + '/signup?from=home']);
});

test('defaults work with only a live key for a native form posting back to /signup', async t => {
  const { get, calls } = await setup(t, {FORM_PATH:'',SUBMIT_PATH:''}, '<form method="POST" class="email"></form>');
  assert.match(await (await get('/signup')).text(), /monocle-enriched/);
  const fields = 'monocle=network-test-value&sentinel_fp=device-test-value&email=local';
  const response = await get('/signup', { method:'POST', headers:{ 'Content-Type':'application/x-www-form-urlencoded', Authorization:'Bearer origin-session' }, body:fields });
  assert.equal(response.status, 201);
  assert.equal(response.headers.get('set-cookie'), 'session=test');
  assert.deepEqual(JSON.parse(calls[1].body), { token:'network-test-value',fingerprintEventId:'device-test-value',event:'signup' });
  assert.equal(calls[1].auth, 'Bearer sk_live_localfixture');
  assert.deepEqual(calls[2], {url:origin + '/signup', body:fields, auth:'Bearer origin-session'});
});

test('retains a preinstalled SDK and respects base-relative actions', async t => {
  const html = '<html><head><base href="/api/"></head><body><form method="post" action="register"></form><script src="' + sdk + '?v=1"></script></body></html>';
  const { get } = await setup(t, {}, html);
  const text = await (await get('/signup')).text();
  assert.equal(text.split(sdk).length-1, 1);
  assert.match(text, /monocle-enriched/);
});

test('leaves other routes alone and never forwards an enforce-mode block to the application', async t => {
  const { get, calls } = await setup(t, {MASKBREAK_MODE:'enforce'});
  const other = await get('/signup-help');
  assert.equal(await other.text(),page);
  assert.equal(other.headers.get('etag'),'"origin"');
  const probe = await get('/api/register?maskbreak_protection_test=' + '1'.repeat(32), {method:'HEAD'});
  assert.equal(probe.headers.get('Maskbreak-Mode'),'enforce');
  assert.equal(calls.length,1);
  const response = await get('/api/register', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({monocle:'network-test-value',sentinel_fp:'device-test-value'})});
  assert.equal(response.status,403);
  assert.deepEqual(calls.map(c=>c.url), [origin + '/signup-help','https://maskbreak.com/v1/evaluate']);
});

test('leaves unrelated forms uninstrumented on the signup page', async t => {
  const {get} = await setup(t, {}, '<html><head><base href="https://other.example/"></head><body><form method="post" action="/api/register"></form></body></html>');
  assert.doesNotMatch(await (await get('/signup')).text(), /sentinel\.js|monocle-enriched/);
});

test('enforce forwards a complete allow exactly once', async t => {
  const evaluation = () => Response.json({
    status: 'success', decision: 'allow', risk_score: 0, ip: '192.0.2.1',
    network: { complete: true, sdk_blocked: false, vpn: false, proxy: false, datacenter: false, anonymous: false, residential: true },
    device_evidence: 'ok',
    device: { complete: true, antidetect: false, automation: false, emulator: false, virtual_machine: false,
      incognito: false, privacy_mode: false, ip_blocklisted: false, high_activity: false, tampering_score: 0 }
  });
  const { get, calls } = await setup(t, {MASKBREAK_MODE: 'enforce'}, page, evaluation);
  const fields = JSON.stringify({monocle: 'network-value', sentinel_fp: 'device-value', csrf: 'origin-value'});
  const response = await get('/api/register', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: fields});
  assert.equal(response.status, 201);
  assert.equal(await response.text(), 'registered');
  assert.equal(calls.length, 2);
  assert.equal(calls[1].body, fields);
  assert.equal(calls[1].auth, null);
});

test('enforce stops an API redirect and keeps the key on the evaluation request', async t => {
  const { get, calls } = await setup(t, {MASKBREAK_MODE: 'enforce'}, page, () => Response.redirect('https://elsewhere.example/', 307));
  const response = await get('/api/register', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({monocle: 'network-value', sentinel_fp: 'device-value'})});
  assert.equal(response.status, 503);
  assert.deepEqual(calls.map(c => c.url), ['https://maskbreak.com/v1/evaluate']);
});

const publicSite = 'site_Abcd0123456789ABCDEFG';
const probe = { environment: { browser: 'fixture' } };
const evidence = { monocle: 'network-value', sentinel_fp: 'device-value', sentinel_tz: 'Europe/Tallinn' };
const expected = { token: evidence.monocle, fingerprintEventId: evidence.sentinel_fp,
  tz: evidence.sentinel_tz, siteId: publicSite, event: 'signup' };

test('native signup forwards the public site, network, device and browser probe while preserving app fields', async t => {
  const { get, calls } = await setup(t, { MASKBREAK_SITE_ID: publicSite });
  const html = await (await get('/signup')).text();
  assert.match(html, new RegExp('data-site="' + publicSite + '"'));
  assert.doesNotMatch(html, /sk_live_/);
  const fields = new URLSearchParams({ ...evidence, sentinel_probe: JSON.stringify(probe), email: 'local@example.invalid' }).toString();
  const result = await get('/api/register', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: fields });
  assert.equal(result.status, 201);
  assert.deepEqual(JSON.parse(calls[1].body), { ...expected, browserProbe: JSON.stringify(probe) });
  assert.equal(calls[2].body, fields);
});

test('JavaScript signup handles the SDK probe object without trusting form-supplied project selectors', async t => {
  const { get, calls } = await setup(t, { MASKBREAK_SITE_ID: publicSite });
  const fields = JSON.stringify({ ...evidence, sentinel_probe: probe, siteId: 'site_elsewhere', projectId: 99 });
  const result = await get('/api/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: fields });
  assert.equal(result.status, 201);
  assert.deepEqual(JSON.parse(calls[0].body), { ...expected, browserProbe: probe });
});

test('preinstalled scripts retain their settings and receive the public ID only when missing', async t => {
  const withScript = site => '<html><body><form method="post" action="/api/register"></form><script src="' + sdk + '" data-probe="off" ' + site + '></script></body></html>';
  const { get } = await setup(t, { MASKBREAK_SITE_ID: publicSite }, withScript(''));
  const html = await (await get('/signup')).text();
  assert.equal(html.split(sdk).length - 1, 1);
  assert.match(html, /data-probe="off"/);
  assert.ok(html.includes('data-site="' + publicSite + '"'));
  const existing = 'data-site="site_Existing0123456789"';
  const installed = await setup(t, { MASKBREAK_SITE_ID: publicSite }, withScript(existing));
  assert.ok((await (await installed.get('/signup')).text()).includes(existing));
});

test('a document without closing tags still receives its site selector', async t => {
  const { get } = await setup(t, {MASKBREAK_SITE_ID:publicSite}, '<form method="post" action="/api/register"></form>');
  const html = await (await get('/signup')).text();
  assert.equal(html.split(sdk).length - 1, 1);
  assert.ok(html.includes('data-site="' + publicSite + '"'));
});

test('invalid selectors never reach the generated tag', async t => {
  const { get } = await setup(t, { MASKBREAK_SITE_ID: 'not-a-public-id' });
  assert.doesNotMatch(await (await get('/signup')).text(), /data-site=|not-a-public-id|data-maskbreak-wait/);
});

test('only the configured native signup gets the bounded wait', async t => {
  const { get } = await setup(t, { MASKBREAK_SITE_ID: publicSite });
  const html = await (await get('/signup')).text();
  assert.equal(html.split('data-maskbreak-wait').length - 1, 1);
  assert.match(html, /<form [^>]*class="store monocle-enriched"[^>]*data-maskbreak-wait="true"/);
  const login = await setup(t, { MASKBREAK_SITE_ID: publicSite, PROTECTED_ACTION: 'login' });
  const loginPage = await (await login.get('/signup')).text();
  assert.match(loginPage, /monocle-enriched/);
  assert.doesNotMatch(loginPage, /data-maskbreak-wait/);
});

test('respects native wait opt-outs and skips script-managed and new-window posts', async t => {
  const attrs = [
    'data-maskbreak-wait="false"', 'onsubmit="register(event)"', 'hx-post="/api/register"',
    'data-hx-post="/api/register"', 'data-remote="true"', 'target="_blank"'
  ];
  const forms = attrs.map(a => '<form method="post" action="/api/register" ' + a + '></form>').join('');
  const { get } = await setup(t, { MASKBREAK_SITE_ID: publicSite, PROTECTED_ACTION: 'signup' }, forms);
  const html = await (await get('/signup')).text();
  assert.equal(html.split('monocle-enriched').length - 1, attrs.length);
  assert.equal(html.split('data-maskbreak-wait').length - 1, 1);
  assert.match(html, /data-maskbreak-wait="false"/);
});

test('enforce requires current complete device and network coverage', async t => {
  const { get, calls } = await setup(t, { MASKBREAK_MODE: 'enforce' }, page, () => Response.json({
    status: 'success', decision: 'allow', risk_score: 0, ip: '192.0.2.1',
    network: { complete: false, sdk_blocked: true, vpn: false, proxy: false, datacenter: false, anonymous: false, tor: false, residential: true },
    device: { complete: true, antidetect: false, automation: false, emulator: false, virtual_machine: false,
      incognito: false, privacy_mode: false, ip_blocklisted: false, high_activity: false, tampering_score: 0 },
    device_evidence: 'ok'
  }));
  const r = await get('/api/register', {method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(evidence)});
  assert.equal(r.status, 503);
  assert.equal(calls.length, 1);
});
