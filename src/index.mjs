import guard from './worker.mjs';

const sdkURL = 'https://maskbreak.com/assets/sentinel.js';

function decorateFormPage(response, pageURL, submitPath) {
  if (response.status !== 200 || response.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'text/html'
      || /^attachment/i.test(response.headers.get('Content-Disposition') || '')) return response;

  let base = pageURL;
  let foundBase = false;
  let matched = false;
  let sdkFound = false;
  function addSDKBeforeEnd(end) {
    if (!matched || sdkFound) return;
    end.before('<script defer src="' + sdkURL + '"></script>', { html: true });
    sdkFound = true;
  }
  const html = new HTMLRewriter()
    .on('base[href]', { element(el) {
      if (foundBase) return;
      foundBase = true;
      try { base = new URL(el.getAttribute('href'), pageURL); } catch { /* Invalid base uses the page URL. */ }
    } })
    .on('script[src]', { element(el) {
      try {
        const src = new URL(el.getAttribute('src'), base);
        if (src.origin + src.pathname === sdkURL) sdkFound = true;
      } catch { /* An invalid script URL cannot supply the SDK. */ }
    } })
    .on('form', { element(el) {
      if (el.getAttribute('method')?.toLowerCase() !== 'post') return;
      const encoding = el.getAttribute('enctype')?.toLowerCase();
      if (encoding && encoding !== 'application/x-www-form-urlencoded') return;
      const action = el.getAttribute('action');
      let target;
      try { target = action ? new URL(action, base) : pageURL; } catch { return; }
      if (target.origin !== pageURL.origin || target.pathname !== submitPath) return;
      const classes = new Set((el.getAttribute('class') || '').split(/\s+/).filter(Boolean));
      classes.add('monocle-enriched');
      el.setAttribute('class', [...classes].join(' '));
      matched = true;
    } })
    .on('body', { element(el) { el.onEndTag(addSDKBeforeEnd); } })
    .onDocument({ end(end) {
      // HTML can legally omit the body end tag.
      if (matched && !sdkFound) end.append('<script defer src="' + sdkURL + '"></script>', { html: true });
    } }).transform(response);
  // Validators and byte lengths from the origin refer to the unmodified HTML.
  for (const header of ['Content-Length', 'ETag', 'Last-Modified', 'Content-MD5', 'Content-Digest', 'Repr-Digest']) html.headers.delete(header);
  return html;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const formPath = env.FORM_PATH || '/signup';
    const submitPath = env.SUBMIT_PATH || formPath;
    const onSubmit = url.pathname === submitPath;
    const probe = request.method === 'HEAD' && /^[a-f0-9]{32}$/.test(url.searchParams.get('maskbreak_protection_test') || '');
    if (onSubmit && (request.method === 'POST' || probe)) {
      return guard.fetch(request, { ...env, PROTECTED_HOST: url.host, PROTECTED_PATH: submitPath, PROTECTED_ACTION: env.PROTECTED_ACTION || 'signup' });
    }
    const response = await fetch(request, { redirect: 'manual' });
    if (request.method === 'GET' && url.protocol === 'https:' && url.pathname === formPath) {
      return decorateFormPage(response, url, submitPath);
    }
    return response;
  },
};
