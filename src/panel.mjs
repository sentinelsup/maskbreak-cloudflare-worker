// Shared by the optional browser dialog and the Worker's native block page.
// Only text and a validated HTTPS support link are customizable, never HTML.
export function panelConfig(raw = {}) {
  const text = (value, fallback, max) => typeof value === 'string' && value.trim()
    ? value.trim().slice(0, max) : fallback;
  let supportUrl = '';
  if (raw.supportUrl) {
    try {
      const url = new URL(raw.supportUrl);
      if (url.protocol === 'https:' && !url.username && !url.password) supportUrl = url.href;
    } catch {
      console.debug('[Maskbreak] Ignored a malformed support URL.');
    }
  }
  return {
    brand: text(raw.brand, 'This website', 60),
    blockTitle: text(raw.blockTitle, 'This request was blocked', 100),
    blockMessage: text(raw.blockMessage, 'We could not safely complete this request. If you think this is a mistake, contact the website owner.', 320),
    reviewTitle: text(raw.reviewTitle, 'One more check before you continue', 100),
    reviewMessage: text(raw.reviewMessage, 'This visit needs additional verification. Your request has not been submitted.', 320),
    accent: /^#[0-9a-f]{6}$/i.test(raw.accent || '') ? raw.accent : '#2733d9',
    supportUrl,
  };
}

const escape = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const panelCSS = `
:host{font-family:system-ui,-apple-system,sans-serif;color:#202a39}
*{box-sizing:border-box}button,a,input{font:inherit}
.mb-panel{width:min(100%,460px);margin:auto;padding:32px;background:#fff;border:1px solid #dde2ea;border-radius:20px;box-shadow:0 20px 70px #15203814;text-align:left;color:#202a39;font:15px/1.6 system-ui,-apple-system,sans-serif}
.mb-top{display:flex;align-items:center;justify-content:space-between;gap:12px;color:#596579;font-size:13px;margin-bottom:28px}.mb-brand{overflow-wrap:anywhere;font-weight:600}
.mb-close{border:1px solid #dde2ea;border-radius:8px;background:white;color:#465267;padding:4px 12px;cursor:pointer}
.mb-icon{width:48px;height:48px;border-radius:14px;display:grid;place-items:center;background:#f0f2ff;color:var(--mb-accent);margin-bottom:20px}
.mb-panel h1{font-size:26px;line-height:1.2;letter-spacing:-.7px;margin:0 0 14px;overflow-wrap:anywhere}.mb-panel p{margin:0 0 20px;color:#596579;overflow-wrap:anywhere}
.mb-note{font-size:13px;padding:12px 14px;border-left:3px solid var(--mb-accent);background:#f6f8fb;margin-bottom:22px}
.mb-support{display:block;text-align:center;border:1px solid #dce1e8;border-radius:10px;padding:11px;color:#202a39;text-decoration:none;font-weight:600}.mb-support:hover{background:#f6f8fb}
.mb-foot{margin-top:24px;border-top:1px solid #e9edf2;padding-top:16px;color:#667387;font-size:12px;display:flex;gap:6px;align-items:center}
.mb-captcha{min-height:70px;margin:0 0 16px}.mb-status{font-size:13px;min-height:21px}
@media(max-width:380px){.mb-panel{padding:22px 16px;border-radius:14px}.mb-panel h1{font-size:23px}}
`;

// Keep one layout for the native Worker response and the browser dialog.
// Only this module supplies tag and attribute names. Custom copy stays text.
function node(tag, attrs, ...children) {
  return { tag, attrs, children: children.filter(child => child !== false) };
}

export function panelTree(decision, raw, { close = false, captcha = false, preview = false } = {}) {
  const config = panelConfig(raw);
  const block = decision === 'block';
  const note = preview ? 'Preview only. No visitor is being checked.' : block ? 'The protected action has not been completed.'
    : captcha ? 'Complete the check to retry this request securely.' : 'The website owner must verify this request before it can continue.';
  return node('section', { class: 'mb-panel', style: '--mb-accent:' + config.accent, 'aria-labelledby': 'mb-title' },
    node('div', { class: 'mb-top' }, node('span', { class: 'mb-brand' }, config.brand),
      close && node('button', { type: 'button', class: 'mb-close', 'aria-label': 'Close' }, 'Close')),
    node('div', { class: 'mb-icon', 'aria-hidden': 'true' },
      node('svg', { width: '26', height: '26', viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.7' },
        node('path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }),
        node('path', { d: block ? 'm9 9 6 6m0-6-6 6' : 'M12 7v6m0 3v1' }))),
    node('h1', { id: 'mb-title' }, block ? config.blockTitle : config.reviewTitle),
    node('p', {}, block ? config.blockMessage : config.reviewMessage),
    captcha && !block && node('div', { class: 'mb-captcha' }),
    captcha && !block && node('p', { class: 'mb-status', role: 'status', 'aria-live': 'polite' }),
    node('div', { class: 'mb-note' }, note),
    !!config.supportUrl && node('a', { class: 'mb-support', href: config.supportUrl, rel: 'noopener noreferrer', target: '_blank' }, 'Contact website support'),
    node('div', { class: 'mb-foot' }, 'Protected by ', node('strong', {}, 'Maskbreak')));
}

function markup(part) {
  if (typeof part === 'string') return escape(part);
  const attributes = Object.entries(part.attrs).map(([name, value]) => ' ' + name + '="' + escape(value) + '"').join('');
  return '<' + part.tag + attributes + '>' + part.children.map(markup).join('') + '</' + part.tag + '>';
}

export function panelMarkup(decision, raw, options) {
  return markup(panelTree(decision, raw, options));
}

export function panelPage(decision, config) {
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>Request ${decision === 'block' ? 'blocked' : 'needs verification'}</title><style>${panelCSS}body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:24px;background:#f5f7fa}</style><body>${panelMarkup(decision, config)}</body></html>`;
}
