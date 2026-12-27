# Maskbreak for Cloudflare Workers

Check signups on an existing website behind Cloudflare. The Worker adds Maskbreak to a matching HTML form and checks its submission before it reaches your server.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/maskbreak-labs/maskbreak-cloudflare-worker)

Open the [Maskbreak Worker setup](https://maskbreak.com/dashboard?install=cloudflare#integration) and paste your signup page URL. If the form submits to another path, enter that URL too. The guide gives you the Cloudflare routes and Worker settings for those addresses.

1. **Deploy.** In Cloudflare, connect your Git account if prompted. Paste your live key from [Maskbreak API keys](https://maskbreak.com/settings#api-keys) into the **MASKBREAK_API_KEY** secret. Set **MASKBREAK_SITE_ID** to the public `site_…` value from the same project's script tag in Projects & sites. Deploy the Worker. The defaults fit a signup page that posts to `/signup`.
2. **Attach your website.** In the new Worker's **Settings → Domains & Routes → Add → Route**, pick your zone and enter your actual hostname and path, for example `www.example.com/signup*`. Keep the final star to include query strings. The hostname needs a proxied DNS record pointing to your existing origin.

Open your signup page and submit a test registration. In [Maskbreak Events](https://maskbreak.com/dashboard#events), open the check and confirm that it includes network and browser data. **Watch** keeps valid submissions moving while you see what your policy recommends. When you're ready to stop flagged submissions, set `MASKBREAK_MODE` to `enforce` in your cloned Worker configuration and deploy it again. Delete the Worker route to remove the integration.

### If your form uses a different URL

| Your site | Set during deployment | Routes to add |
| --- | --- | --- |
| Form and submission at `/register` | `FORM_PATH=/register` | `www.example.com/register*` |
| Page at `/signup`, submission at `/api/register` | `FORM_PATH=/signup`, `SUBMIT_PATH=/api/register` | `www.example.com/signup*` and `www.example.com/api/register*` |

Use the exact paths including trailing slashes. If you protect login, checkout or account recovery, also set `PROTECTED_ACTION` to `login`, `checkout` or `account_recovery`. Neighboring pages and static files pass through to your origin. Use a Worker **Route** with an existing origin. A Custom Domain, a standalone workers.dev address or a hostname already served by another Worker needs a different origin configuration.

### Which forms work automatically?

Standard server-rendered, URL-encoded POST forms on the configured HTTPS page work without source edits. The Worker keeps your fields, cookies, CSRF checks and origin response. If the site already loads the Maskbreak script, the Worker reuses it. If that tag already has a `data-site` attribute, confirm it matches your project. Content Security Policy stays in effect.

With a valid `MASKBREAK_SITE_ID` and the default `signup` action, the Worker adds `data-maskbreak-wait="true"` to matching native forms. If a visitor submits before the readings arrive, the SDK waits up to one second for them. A ready form submits immediately. A blocked collector can still leave an incomplete check.

If JavaScript takes over submission, put `data-maskbreak-wait="false"` on the form to keep your handler in control. The Worker preserves this choice and skips the wait for forms with `onsubmit`, `hx-post`, `data-hx-post`, `data-remote` or a different target window.

For a JavaScript app that renders its form in the browser or sends JSON, use the [browser SDK instructions](https://maskbreak.com/examples/cloudflare-workers/README.md#connect-the-browser). Call `await Sentinel.collect({ waitForBoth: true })` once per submission and map the results to your POST fields. Use `token` for `monocle`, `fingerprintEventId` for `sentinel_fp`, `browserProbe` for `sentinel_probe` and `tz` for `sentinel_tz`. Multipart file uploads are outside the guard's supported formats. If your site uses a strict CSP, allow the SDK and its collectors as described in the [integration guide](https://maskbreak.com/integrate.md).

### What the Worker does

The Worker sends the network token, device event, available browser probe and time zone, configured site ID and form action to Maskbreak. A Mask ID appears only on eligible live checks with verified device evidence and a usable browser probe. A route test alone cannot produce one. The secret stays in the Worker. Each submitted live evaluation uses your Maskbreak allowance. A page view, unrelated request or route probe does not consume a check.

In watch mode, a missing token or an API outage forwards the submission. A stalled or oversized streamed body that the Worker can no longer forward receives an error. The guard supports bodies up to 64 KiB. In enforce mode, a complete allow proceeds, block returns 403, and review returns 409. Incomplete checks and API errors stop that submission. At the monthly limit, submissions continue by default. See the [complete guard behavior](https://maskbreak.com/examples/cloudflare-workers/README.md) for quotas, optional verification and origin restrictions.

To check the route without creating an account or using a check, open **Block response → Install on your site → Test my protection** in Maskbreak. This verifies the route and rollout mode. A real submission verifies that the API key and both collectors work.

### Local development

Run `npm ci`, `npm test` and `npx wrangler deploy --dry-run` with Node.js 22. No Cloudflare account or live Maskbreak key is needed for the tests. The guard and block-page modules correspond to Maskbreak's [published Worker example](https://maskbreak.com/examples/cloudflare-workers/README.md).
