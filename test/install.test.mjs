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
    network: { vpn: false, proxy: false, datacenter: false, anonymous: false, tor: false, residential: true },
    device: { antidetect: false, automation: false, emulator: false, virtual_machine: false,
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
