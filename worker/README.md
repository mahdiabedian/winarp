# Cloudflare Worker for WARP MASQUE Registration

Browsers cannot call `api.cloudflareclient.com` directly due to missing CORS headers. This standalone, zero-dependency Worker registers a free Cloudflare WARP account with an ECDSA P-256 MASQUE device key and returns `usque`-compatible JSON with `Access-Control-Allow-Origin: *`.

## Option 1: Cloudflare Dashboard (Copy-Paste)

1. Sign in to the free [Cloudflare Workers](https://dash.cloudflare.com/) dashboard.
2. Click **Create** → **Create Worker** and choose a name (e.g. `winarp-warp`).
3. Click **Deploy**, then **Edit code**.
4. Replace the default script with the entire contents of [`worker.js`](worker.js).
5. Click **Deploy**.
6. Paste your Worker URL (e.g. `https://winarp-warp.<your-subdomain>.workers.dev/`) into WinARP's **Registration API URL** field.

## Option 2: Wrangler CLI

```bash
npm i -g wrangler
wrangler login
wrangler deploy worker/worker.js --name winarp-warp --compatibility-date 2025-01-01
```

## Censored Networks Tip

Default `*.workers.dev` subdomains are throttled or blocked on some ISPs (including in Iran):

- **Recommended:** Attach a custom domain you own to Cloudflare and bind a route/custom domain (e.g. `warp-api.yourdomain.com`) under **Settings → Domains & Routes**.
- **Fallback:** Run `node scripts/register.mjs` locally with Node.js v20+ and paste the JSON output directly into the WinARP web page.
