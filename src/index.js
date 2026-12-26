import { EmailMessage } from 'cloudflare:email';

// Emails the site owner (best effort; never blocks or breaks a request).
async function notify(env, subject, text) {
  try {
    if (!env.NOTIFY || !env.NOTIFY_TO || !env.NOTIFY_FROM) return;
    const clean = (v) => String(v).replace(/[\r\n]+/g, ' ').slice(0, 200);
    const raw = [
      'From: Tonerly Quotes <' + env.NOTIFY_FROM + '>',
      'To: ' + env.NOTIFY_TO,
      'Subject: ' + clean(subject),
      'Date: ' + new Date().toUTCString(),
      'Message-ID: <' + Date.now() + '.' + Math.random().toString(36).slice(2) + '@tonerlyquotes.ca>',
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      '',
      String(text).slice(0, 4000),
    ].join('\r\n');
    await env.NOTIFY.send(new EmailMessage(env.NOTIFY_FROM, env.NOTIFY_TO, raw));
  } catch (e) { /* ignore */ }
}

// Saves each signed-in user's own prices, logo and clients (with saved quotes) in Workers KV.
// The user is identified by the Cloudflare Access login token, which is verified here.

const MAX_KEYS = 8000;
const MAX_CLIENTS = 150;
const MAX_QUOTES = 20;
const MAX_CLIENT_PRICES = 200;
const MAX_STATE = 60000;
let certCache = null;

function b64urlToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function getCerts(env) {
  if (certCache && certCache.t > Date.now() - 3600_000) return certCache.keys;
  const r = await fetch(`https://${env.TEAM_DOMAIN}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error('certs');
  const j = await r.json();
  certCache = { t: Date.now(), keys: j.keys };
  return j.keys;
}

async function userEmail(request, env) {
  const token = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1])));
    const keys = await getCerts(env);
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]));
    if (!ok) return null;
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!aud.includes(env.POLICY_AUD)) return null;
    if (payload.iss !== `https://${env.TEAM_DOMAIN}`) return null;
    if (!payload.exp || payload.exp * 1000 < Date.now()) return null;
    return typeof payload.email === 'string' ? payload.email.toLowerCase() : null;
  } catch (e) {
    return null;
  }
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
}

function isAdmin(email, env) {
  return email === String(env.ADMIN_EMAIL || '').toLowerCase();
}

function esc(s) {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function pendingPage(email) {
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Access requested – Tonerly Quotes</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#f4f6f8;color:#1b2733;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}
.c{background:#fff;border-radius:12px;padding:28px;max-width:420px;box-shadow:0 2px 12px rgba(0,0,0,.08)}h1{font-size:20px;margin:0 0 12px}p{line-height:1.5;margin:8px 0}a{color:#0b5cad}</style></head>
<body><div class="c"><h1>Access requested</h1><p>Thanks. Your request for <b>${esc(email)}</b> has been sent for approval.</p><p>Once it is approved, reload this page and you will be in. There is nothing else you need to do.</p><p><a href="/cdn-cgi/access/logout">Sign out</a></p></div></body></html>`;
  return new Response(html, { status: 403, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
}

// Stripe webhook: a paid invoice approves the payer's email until the end of the paid period (plus a short grace).
// No renewal means the key simply expires. Emails approved by hand have no expiry and are never touched.
async function stripeValid(request, raw, secret) {
  const h = request.headers.get('stripe-signature') || '';
  const parts = Object.fromEntries(h.split(',').map((p) => { const i = p.indexOf('='); return [p.slice(0, i).trim(), p.slice(i + 1)]; }));
  const t = Number(parts.t);
  if (!t || Math.abs(Date.now() / 1000 - t) > 300 || !parts.v1) return false;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(t + '.' + raw)));
  const hex = Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
  if (hex.length !== parts.v1.length) return false;
  let d = 0;
  for (let i = 0; i < hex.length; i++) d |= hex.charCodeAt(i) ^ parts.v1.charCodeAt(i);
  return d === 0;
}

async function stripeWebhook(request, env, ctx) {
  if (!env.STRIPE_WEBHOOK_SECRET) return json({ error: 'not configured' }, 503);
  const raw = await request.text();
  if (raw.length > 500000 || !(await stripeValid(request, raw, env.STRIPE_WEBHOOK_SECRET))) return json({ error: 'bad signature' }, 400);
  let ev;
  try { ev = JSON.parse(raw); } catch (e) { return json({ error: 'bad json' }, 400); }
  if (ev.type === 'invoice.paid') {
    const inv = (ev.data && ev.data.object) || {};
    const email = String(inv.customer_email || '').trim().toLowerCase();
    const lines = (inv.lines && inv.lines.data) || [];
    let end = 0;
    for (const l of lines) if (l.period && l.period.end > end) end = l.period.end;
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 200 && end && inv.amount_paid > 0) {
      const ttl = Math.min(Math.max(Math.floor(end - Date.now() / 1000) + 3 * 86400, 86400), 400 * 86400);
      const cur = await env.PRICES.getWithMetadata('ok:' + email);
      const manual = cur.value !== null && !(cur.metadata && (cur.metadata.src === 'stripe' || cur.metadata.src === 'trial'));
      if (!manual) {
        await env.PRICES.put('ok:' + email, '1', { expirationTtl: ttl, metadata: { src: 'stripe' } });
        await env.PRICES.delete('pend:' + email);
        if (cur.value === null) ctx.waitUntil(notify(env, 'New paid subscriber: ' + email, email + ' paid and now has access to Tonerly Quotes.'));
      }
    }
  }
  return json({ received: true });
}

const PUBLIC_PATHS = new Set(['/', '/index.html', '/logo.png', '/terms', '/terms.html', '/privacy', '/privacy.html', '/faq', '/faq.html', '/welcome', '/welcome.html', '/robots.txt', '/sitemap.xml']);
let COUNT = null;
// Backups: a full copy of every KV key goes to R2 each night (kept 30 days) and on demand from the admin page.
async function dumpAll(env) {
  const names = [];
  let cursor;
  do {
    const r = await env.PRICES.list({ limit: 1000, cursor });
    for (const k of r.keys) names.push({ n: k.name, e: k.expiration || null, m: k.metadata || null });
    cursor = r.list_complete ? undefined : r.cursor;
  } while (cursor);
  const out = {};
  for (let i = 0; i < names.length; i += 100) {
    const chunk = names.slice(i, i + 100);
    const got = await env.PRICES.get(chunk.map((c) => c.n));
    for (const c of chunk) {
      const v = got.get(c.n);
      if (v !== null && v !== undefined) out[c.n] = { v, e: c.e, m: c.m };
    }
  }
  return { taken: new Date().toISOString(), count: Object.keys(out).length, keys: out };
}

async function runBackup(env, label) {
  if (!env.BACKUPS) throw new Error('backup storage not connected');
  const snap = await dumpAll(env);
  const name = 'backups/' + (label || snap.taken.slice(0, 10)) + '.json';
  await env.BACKUPS.put(name, JSON.stringify(snap), { httpMetadata: { contentType: 'application/json' } });
  return { name, count: snap.count, taken: snap.taken };
}

async function pruneBackups(env, keep) {
  const r = await env.BACKUPS.list({ prefix: 'backups/2' });
  const names = r.objects.map((o) => o.key).sort();
  for (const n of names.slice(0, Math.max(0, names.length - keep))) await env.BACKUPS.delete(n);
}

async function restoreBackup(env, date, scope, email) {
  if (!env.BACKUPS) throw new Error('backup storage not connected');
  if (!/^[0-9a-z-]{4,40}$/.test(date)) throw new Error('bad backup name');
  const obj = await env.BACKUPS.get('backups/' + date + '.json');
  if (!obj) throw new Error('backup not found');
  const snap = JSON.parse(await obj.text());
  await runBackup(env, 'pre-restore-' + new Date().toISOString().replace(/[:.]/g, '-'));
  const userPrefixes = ['u:', 'cl:', 'prof:', 'logo:'];
  let n = 0;
  for (const [k, rec] of Object.entries(snap.keys)) {
    if (scope === 'user' && !userPrefixes.some((pre) => k === pre + email)) continue;
    const opts = {};
    if (rec.e) { if (rec.e * 1000 < Date.now() + 90000) continue; opts.expiration = rec.e; }
    if (rec.m) opts.metadata = rec.m;
    await env.PRICES.put(k, rec.v, opts);
    n++;
  }
  return n;
}

// Daily follow-up reminder emails. Only runs when an unrestricted EMAIL send binding exists
// (Workers Paid + Email Sending onboarded) and the user ticked "Email me a daily reminder".
async function runReminders(env) {
  if (!env.EMAIL) return 0;
  const today = new Date().toLocaleDateString('en-CA', { timeZone: 'America/Edmonton' });
  let cursor, sent = 0;
  do {
    const l = await env.PRICES.list({ prefix: 'prof:', cursor });
    for (const k of l.keys) {
      try {
        const email = k.name.slice(5);
        const p = JSON.parse((await env.PRICES.get(k.name)) || 'null');
        if (!p || !p.remind || !/^[^\s@]+@[^\s@]+$/.test(email)) continue;
        const cl = (await env.PRICES.get('cl:' + email, 'json')) || {};
        const due = [];
        for (const c of Object.values(cl)) {
          const qs = c.quotes ? Object.values(c.quotes) : (c.quote ? [c.quote] : []);
          for (const q of qs) if (q && q.fu && q.fu <= today && !q.fst) due.push({ name: c.name, qno: q.qno || 'Quote', fu: q.fu });
        }
        if (!due.length) continue;
        due.sort((a, b) => (a.fu < b.fu ? -1 : 1));
        const lines = due.slice(0, 30).map((d) => '- ' + d.name + ', ' + d.qno + (d.fu < today ? ' (was due ' + d.fu + ')' : ' (due today)'));
        const text = ['You have ' + due.length + ' quote' + (due.length === 1 ? '' : 's') + ' to follow up on:', '', ...lines, '', 'Open them here: https://tonerlyquotes.ca/customers.html', '', 'Mark a quote Won or Lost, or move its date, to stop these reminders. To turn the daily email off, untick it on the Customers page.'].join('\n');
        await env.EMAIL.send({ to: email, from: { email: 'reminders@tonerlyquotes.ca', name: 'Tonerly Quotes' }, subject: due.length + ' quote follow-up' + (due.length === 1 ? '' : 's') + ' due', text });
        sent++;
      } catch (e) { /* skip this user */ }
    }
    cursor = l.list_complete ? undefined : l.cursor;
  } while (cursor);
  return sent;
}

function trialEndedPage(email) {
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Free trial ended – Tonerly Quotes</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#f4f6f8;color:#1b2733;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}
.c{background:#fff;border-radius:12px;padding:28px;max-width:440px;box-shadow:0 2px 12px rgba(0,0,0,.08)}h1{font-size:20px;margin:0 0 12px}p{line-height:1.5;margin:8px 0}a{color:#0b5cad}
.b{display:block;text-align:center;background:#2a59d6;color:#fff;text-decoration:none;padding:12px;border-radius:8px;margin:10px 0;font-weight:600}.b.g{background:#fff;color:#2a59d6;border:1px solid #2a59d6}</style></head>
<body><div class="c"><h1>Your free trial has ended</h1><p>Thanks for trying Tonerly Quotes. Your quotes, customers and prices are saved and will be here when you subscribe.</p>
<a class="b" href="https://buy.stripe.com/bJe7sE0dy5Gd3nHfhnc7u01">Subscribe monthly, $19.99 CAD</a>
<a class="b g" href="https://buy.stripe.com/cNi00ce4oc4B0bv6KRc7u00">Subscribe yearly, $199.90 CAD</a>
<p><b>Important:</b> pay with <b>${esc(email)}</b>, the email you sign in with. Access turns on automatically after payment. Reload this page once you have paid.</p>
<p>Questions? <a href="mailto:sales@tonerlyquotes.ca">sales@tonerlyquotes.ca</a> &middot; <a href="/cdn-cgi/access/logout">Sign out</a></p></div></body></html>`;
  return new Response(html, { status: 403, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
}

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      if (event.cron === '17 14 * * *') { try { await runReminders(env); } catch (e) {} return; }
      try { await runBackup(env); await pruneBackups(env, 30); }
      catch (e) { await notify(env, 'Tonerly backup FAILED', String(e && e.message || e)); }
    })());
  },
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const isApi = url.pathname.startsWith('/api/');
    // Block cross-site requests that change data (CSRF). Browsers send Sec-Fetch-Site; our own pages are same-origin.
    if (isApi && request.method !== 'GET' && request.method !== 'HEAD' && request.headers.get('sec-fetch-site') === 'cross-site') return json({ error: 'cross-site request blocked' }, 403);
    if (url.pathname === '/api/stripe-webhook' && request.method === 'POST') return stripeWebhook(request, env, ctx);
    // Public pages (home, legal, FAQ) are open to everyone, including payment-provider reviewers. Static files only, no data.
    if ((request.method === 'GET' || request.method === 'HEAD') && PUBLIC_PATHS.has(url.pathname)) return env.ASSETS.fetch(request);
    const email = await userEmail(request, env);
    if (!email) return isApi ? json({ error: 'not signed in' }, 401) : new Response('Sign in required', { status: 401 });

    // Approval gate: anyone can sign in with an email code, but only approved people get in.
    const admin = isAdmin(email, env);
    if (!admin && !(await env.PRICES.get('ok:' + email))) {
      if (await env.PRICES.get('trial:' + email)) {
        if (url.pathname === '/api/me') return json({ email, approved: false, admin: false, trialEnded: true });
        if (isApi) return json({ error: 'trial ended' }, 403);
        return (request.headers.get('accept') || '').includes('text/html') ? trialEndedPage(email) : new Response('Free trial ended', { status: 403 });
      }
      if (!(await env.PRICES.get('pend:' + email))) {
        await env.PRICES.put('pend:' + email, JSON.stringify({ t: Date.now() }), { expirationTtl: 60 * 86400 });
        ctx.waitUntil(notify(env, 'New access request: ' + email, email + ' has asked for access to Tonerly Quotes.\n\nApprove or deny: https://tonerlyquotes.ca/admin.html'));
      }
      if (url.pathname === '/api/me') return json({ email, approved: false, admin: false });
      if (isApi) return json({ error: 'pending approval' }, 403);
      const wantsHtml = (request.headers.get('accept') || '').includes('text/html');
      return wantsHtml ? pendingPage(email) : new Response('Pending approval', { status: 403 });
    }

    if (url.pathname === '/api/me') {
      const o = { email, approved: true, admin };
      if (admin) o.pending = (await env.PRICES.list({ prefix: 'pend:', limit: 1000 })).keys.length;
      return json(o);
    }

    if (url.pathname === '/api/admin/backup') {
      if (!admin) return json({ error: 'forbidden' }, 403);
      if (!env.BACKUPS) return json({ error: 'Backup storage is not connected yet.' }, 503);
      try {
        if (request.method === 'GET') {
          const r = await env.BACKUPS.list({ prefix: 'backups/' });
          const items = r.objects.map((o) => ({ name: o.key.slice(8, -5), size: o.size, at: o.uploaded })).sort((a, b) => (a.name < b.name ? 1 : -1));
          const dl = url.searchParams.get('download');
          if (dl) {
            if (!/^[0-9a-z-]{4,40}$/.test(dl)) return json({ error: 'bad name' }, 400);
            const o = await env.BACKUPS.get('backups/' + dl + '.json');
            if (!o) return json({ error: 'not found' }, 404);
            return new Response(o.body, { headers: { 'content-type': 'application/json', 'content-disposition': 'attachment; filename="tonerly-backup-' + dl + '.json"', 'cache-control': 'no-store' } });
          }
          return json({ items });
        }
        if (request.method === 'POST') {
          let b;
          try { b = await request.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
          if (b.action === 'run') { const r = await runBackup(env, new Date().toISOString().slice(0, 10)); await pruneBackups(env, 30); return json({ ok: true, ...r }); }
          if (b.action === 'restore') {
            const scope = b.scope === 'user' ? 'user' : 'all';
            const target = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '';
            if (scope === 'user' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(target)) return json({ error: 'bad email' }, 400);
            const n = await restoreBackup(env, String(b.date || ''), scope, target);
            return json({ ok: true, restored: n });
          }
          return json({ error: 'bad action' }, 400);
        }
        return json({ error: 'method not allowed' }, 405);
      } catch (e) { return json({ error: String(e && e.message || e).slice(0, 200) }, 500); }
    }

    if (url.pathname === '/api/admin') {
      if (!admin) return json({ error: 'forbidden' }, 403);
      if (request.method === 'GET') {
        const names = async (p) => (await env.PRICES.list({ prefix: p, limit: 1000 })).keys.map((k) => k.name.slice(p.length)).sort();
        const info = {};
        for (const k of (await env.PRICES.list({ prefix: 'ok:', limit: 1000 })).keys) info[k.name.slice(3)] = { src: (k.metadata && k.metadata.src) || 'manual', exp: k.expiration ? k.expiration * 1000 : 0 };
        return json({ pending: await names('pend:'), approved: await names('ok:'), info });
      }
      if (request.method === 'POST') {
        let b;
        try { b = await request.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
        const target = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '';
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(target) || target.length > 200) return json({ error: 'bad email' }, 400);
        if (b.action === 'approve') { await env.PRICES.put('ok:' + target, '1'); await env.PRICES.delete('pend:' + target); return json({ ok: true }); }
        if (b.action === 'trial') {
          const days = Math.min(Math.max(parseInt(b.days, 10) || 30, 1), 90);
          const cur = await env.PRICES.getWithMetadata('ok:' + target);
          if (cur.value !== null && !(cur.metadata && cur.metadata.src === 'trial')) return json({ error: 'That email already has access.' }, 400);
          if (cur.value === null && (await env.PRICES.get('trial:' + target))) return json({ error: 'That email already had a free trial.' }, 400);
          const exp = Date.now() + days * 86400000;
          await env.PRICES.put('ok:' + target, '1', { expirationTtl: days * 86400, metadata: { src: 'trial', exp } });
          await env.PRICES.put('trial:' + target, String(exp), { expirationTtl: 400 * 86400 });
          await env.PRICES.delete('pend:' + target);
          return json({ ok: true });
        }
        if (b.action === 'deny') { await env.PRICES.delete('pend:' + target); return json({ ok: true }); }
        if (b.action === 'revoke') { await env.PRICES.delete('ok:' + target); return json({ ok: true }); }
        return json({ error: 'bad action' }, 400);
      }
      return json({ error: 'method not allowed' }, 405);
    }

    if (url.pathname === '/api/feedback') {
      if (request.method === 'POST') {
        let b;
        try { b = await request.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
        const t = (v, n) => (typeof v === 'string' ? v.trim().slice(0, n) : '');
        const rec = { email, ts: Date.now(), model: t(b.model, 120), part: t(b.part, 80), kind: t(b.kind, 40), correct: t(b.correct, 200), details: t(b.details, 1500) };
        if (!rec.model || !rec.kind || (!rec.part && !rec.details)) return json({ error: 'missing fields' }, 400);
        const mine = (await env.PRICES.list({ prefix: 'fb:', limit: 1000 })).keys.length;
        if (mine >= 500) return json({ error: 'too many reports waiting, try again later' }, 429);
        const id = rec.ts + '-' + Math.random().toString(36).slice(2, 7);
        await env.PRICES.put('fb:' + id, JSON.stringify(rec));
        ctx.waitUntil(notify(env, 'Part number report: ' + rec.model, 'From: ' + email + '\nPrinter: ' + rec.model + '\nIssue: ' + rec.kind + '\nPart: ' + rec.part + '\nCorrect: ' + rec.correct + '\nDetails: ' + rec.details + '\n\nReview: https://tonerlyquotes.ca/admin.html'));
        return json({ ok: true });
      }
      if (!admin) return json({ error: 'forbidden' }, 403);
      if (request.method === 'GET') {
        const ks = (await env.PRICES.list({ prefix: 'fb:', limit: 500 })).keys;
        const items = [];
        for (const k of ks) { const v = await env.PRICES.get(k.name); if (v) { try { const o = JSON.parse(v); o.id = k.name.slice(3); items.push(o); } catch (e) {} } }
        items.sort((a, c) => c.ts - a.ts);
        return json({ items });
      }
      if (request.method === 'DELETE') {
        const id = url.searchParams.get('id') || '';
        if (!/^[0-9a-z-]{5,40}$/.test(id)) return json({ error: 'bad id' }, 400);
        await env.PRICES.delete('fb:' + id);
        return json({ ok: true });
      }
      return json({ error: 'method not allowed' }, 405);
    }

    if (url.pathname === '/admin.html' && !admin) return new Response('Not found', { status: 404 });

    if (url.pathname === '/api/count' && request.method === 'GET') {
      try {
        if (!COUNT) {
          const r = await env.ASSETS.fetch(new Request(new URL('/quote.html', url)));
          const m = /var DATA = (\[.*?\]);\n/s.exec(await r.text());
          const d = JSON.parse(m[1]);
          const dd = d.filter((p) => !p.x);
          COUNT = { models: dd.length, brands: new Set(dd.map((p) => p.b)).size };
        }
        return json(COUNT);
      } catch (e) { return json({ error: 'unavailable' }, 503); }
    }

    if (url.pathname !== '/api/prices' && url.pathname !== '/api/logo' && url.pathname !== '/api/profile' && url.pathname !== '/api/clients') return env.ASSETS.fetch(request);

    const kvKey = 'u:' + email;

    if (url.pathname === '/api/clients') {
      const ck = 'cl:' + email;
      const all = (await env.PRICES.get(ck, 'json')) || {};
      if (request.method === 'GET') return json({ clients: all });
      if (request.method === 'DELETE') {
        const id = url.searchParams.get('id') || '';
        delete all[id];
        await env.PRICES.put(ck, JSON.stringify(all));
        return json({ ok: true });
      }
      if (request.method === 'PUT') {
        let body;
        try { body = await request.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
        const id = typeof body.id === 'string' ? body.id : '';
        const name = typeof body.name === 'string' ? body.name.trim().slice(0, 80) : '';
        if (!/^c[a-z0-9]{3,24}$/.test(id) || !name) return json({ error: 'bad client' }, 400);
        if (!(id in all) && Object.keys(all).length >= MAX_CLIENTS) return json({ error: 'too many clients' }, 400);
        const rec = all[id] || {};
        rec.name = name;
        rec.updated = Date.now();
        if (typeof body.notes === 'string') rec.notes = body.notes.slice(0, 4000);
        if (body.status === 'quoted' || body.status === 'buying') rec.status = body.status;
        if (body.contact && typeof body.contact === 'object') {
          const c = {};
          for (const f of ['person', 'phone', 'email', 'address']) {
            if (typeof body.contact[f] === 'string' && body.contact[f].trim()) c[f] = body.contact[f].trim().slice(0, f === 'address' ? 300 : 120);
          }
          rec.contact = c;
        }
        if (body.pnote && Number.isInteger(body.pnote.key) && body.pnote.key >= 0 && body.pnote.key < 100000 && typeof body.pnote.text === 'string') {
          rec.pnotes = rec.pnotes || {};
          const t = body.pnote.text.trim().slice(0, 500);
          if (!t) delete rec.pnotes[body.pnote.key];
          else if (body.pnote.key in rec.pnotes || Object.keys(rec.pnotes).length < 300) rec.pnotes[body.pnote.key] = t;
        }
        if (body.csup && typeof body.csup === 'object' && Number.isInteger(body.csup.key) && body.csup.key >= 0 && body.csup.key < 100000) {
          rec.csup = rec.csup || {};
          const hid = Array.isArray(body.csup.hidden) ? body.csup.hidden.filter((x) => typeof x === 'string' && x.length > 0).map((x) => x.slice(0, 80)).slice(0, 60) : [];
          const ext = [];
          for (const x of (Array.isArray(body.csup.extra) ? body.csup.extra : []).slice(0, 30)) {
            if (!x || typeof x !== 'object' || (x.k !== 'Toner' && x.k !== 'Drum') || typeof x.t !== 'string' || !x.t.trim()) continue;
            const e = { k: x.k, t: x.t.trim().slice(0, 60) };
            if (x.c === true) e.c = true;
            if (typeof x.d === 'string' && x.d.trim()) e.d = x.d.trim().slice(0, 100);
            if (Number.isInteger(x.y) && x.y > 0 && x.y < 10000000) e.y = x.y;
            if (typeof x.p === 'number' && isFinite(x.p) && x.p >= 0 && x.p < 10000000) e.p = Math.round(x.p * 100) / 100;
            ext.push(e);
          }
          const pk = String(body.csup.key);
          if (!hid.length && !ext.length) delete rec.csup[pk];
          else if (pk in rec.csup || Object.keys(rec.csup).length < 300) rec.csup[pk] = { hidden: hid, extra: ext };
          else return json({ error: 'too many customised printers' }, 400);
        }
        if (body.cprice && typeof body.cprice === 'object' && typeof body.cprice.key === 'string' && body.cprice.key.length > 0 && body.cprice.key.length <= 120) {
          rec.prices = rec.prices || {};
          const pk = body.cprice.key, pv = body.cprice.price;
          if (pv === null) delete rec.prices[pk];
          else if (typeof pv === 'number' && isFinite(pv) && pv >= 0 && pv < 10000000) {
            if (!(pk in rec.prices) && Object.keys(rec.prices).length >= MAX_CLIENT_PRICES) return json({ error: 'too many prices' }, 400);
            rec.prices[pk] = Math.round(pv * 100) / 100;
          } else return json({ error: 'bad price' }, 400);
        }
        if (body.tool === 'quote' || body.tool === 'margin') {
          if (!body.state || typeof body.state !== 'object' || JSON.stringify(body.state).length > MAX_STATE) return json({ error: 'quote too large' }, 400);
          if (body.tool === 'quote' && typeof body.qid === 'string' && /^q[a-z0-9]{1,24}$/.test(body.qid) && !rec.quotes && rec.quote && typeof rec.quote === 'object') {
            rec.quotes = {};
            const lq = rec.quote.qid || 'q0';
            if (lq !== body.qid) { rec.quote.qid = lq; rec.quotes[lq] = rec.quote; }
          }
          rec[body.tool] = body.state;
          if (body.tool === 'quote' && typeof body.qid === 'string' && /^q[a-z0-9]{1,24}$/.test(body.qid)) {
            rec.quotes = rec.quotes || {};
            if (!(body.qid in rec.quotes) && Object.keys(rec.quotes).length >= MAX_QUOTES) return json({ error: 'too many quotes for this client' }, 400);
            rec.quotes[body.qid] = body.state;
          }
        }
        if (body.tool === 'machine') {
          if (!body.state || typeof body.state !== 'object' || JSON.stringify(body.state).length > MAX_STATE) return json({ error: 'quote too large' }, 400);
          if (typeof body.qid !== 'string' || !/^m[a-z0-9]{1,24}$/.test(body.qid)) return json({ error: 'bad quote id' }, 400);
          rec.machines = rec.machines || {};
          if (!(body.qid in rec.machines) && Object.keys(rec.machines).length >= MAX_QUOTES) return json({ error: 'too many machine quotes for this client' }, 400);
          rec.machines[body.qid] = body.state;
        }
        if (typeof body.delm === 'string' && rec.machines && body.delm in rec.machines) delete rec.machines[body.delm];
        if (typeof body.delq === 'string' && !(rec.quotes && Object.keys(rec.quotes).length) && rec.quote && (rec.quote.qid || 'q0') === body.delq) delete rec.quote;
        if (typeof body.delq === 'string' && rec.quotes && body.delq in rec.quotes) {
          delete rec.quotes[body.delq];
          if (rec.quote && rec.quote.qid === body.delq) {
            const left = Object.values(rec.quotes).sort((x, y) => (y.ts || 0) - (x.ts || 0));
            if (left.length) rec.quote = left[0]; else delete rec.quote;
          }
        }
        if (body.fup && typeof body.fup === 'object' && typeof body.fup.qid === 'string' && /^q[a-z0-9]{1,24}$/.test(body.fup.qid)) {
          const fqid = body.fup.qid;
          const fu = typeof body.fup.fu === 'string' && /^\d{4}-\d\d-\d\d$/.test(body.fup.fu) ? body.fup.fu : '';
          const fst = body.fup.fst === 'won' || body.fup.fst === 'lost' ? body.fup.fst : '';
          const applyFup = (q) => {
            if (!q || typeof q !== 'object') return;
            if (body.fup.fu !== undefined) { if (fu) q.fu = fu; else delete q.fu; }
            if (body.fup.fst !== undefined) { if (fst) q.fst = fst; else delete q.fst; }
          };
          if (rec.quotes && rec.quotes[fqid]) applyFup(rec.quotes[fqid]);
          if (rec.quote && (rec.quote.qid || 'q0') === fqid) applyFup(rec.quote);
        }
        all[id] = rec;
        await env.PRICES.put(ck, JSON.stringify(all));
        return json({ ok: true });
      }
      return json({ error: 'method not allowed' }, 405);
    }

    if (url.pathname === '/api/profile') {
      const profKey = 'prof:' + email;
      if (request.method === 'GET') {
        let p = null;
        try { p = JSON.parse((await env.PRICES.get(profKey)) || 'null'); } catch (e) {}
        return json({ by: (p && p.by) || '', company: (p && p.company) || '', remind: !!(p && p.remind), canRemind: !!env.EMAIL });
      }
      if (request.method === 'PUT') {
        let body;
        try { body = await request.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
        const by = typeof body.by === 'string' ? body.by.trim().slice(0, 120) : '';
        const company = typeof body.company === 'string' ? body.company.trim().slice(0, 600) : '';
        let old = null;
        try { old = JSON.parse((await env.PRICES.get(profKey)) || 'null'); } catch (e) {}
        const remind = typeof body.remind === 'boolean' ? body.remind : !!(old && old.remind);
        await env.PRICES.put(profKey, JSON.stringify({ by, company, remind }));
        return json({ ok: true });
      }
      return json({ error: 'method not allowed' }, 405);
    }

    if (url.pathname === '/api/logo') {
      const logoKey = 'logo:' + email;
      if (request.method === 'GET') return json({ logo: (await env.PRICES.get(logoKey)) || null });
      if (request.method === 'DELETE') { await env.PRICES.delete(logoKey); return json({ ok: true }); }
      if (request.method === 'PUT') {
        let body;
        try { body = await request.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
        if (body.logo === null) { await env.PRICES.delete(logoKey); return json({ ok: true }); }
        const v = body.logo;
        if (typeof v !== 'string' || v.length > 400000 || !/^data:image\/(png|jpeg);base64,[A-Za-z0-9+\/=]+$/.test(v)) return json({ error: 'bad logo' }, 400);
        await env.PRICES.put(logoKey, v);
        return json({ ok: true });
      }
      return json({ error: 'method not allowed' }, 405);
    }

    if (request.method === 'GET') {
      const prices = (await env.PRICES.get(kvKey, 'json')) || {};
      return json({ email, prices });
    }

    if (request.method === 'PUT') {
      let body;
      try { body = await request.json(); } catch (e) { return json({ error: 'bad json' }, 400); }
      if (body.clear === true) { await env.PRICES.delete(kvKey); return json({ ok: true }); }
      if (Array.isArray(body.remove)) {
        const cur = (await env.PRICES.get(kvKey, 'json')) || {};
        for (const k0 of body.remove.slice(0, MAX_KEYS)) delete cur[String(k0).trim().slice(0, 140)];
        await env.PRICES.put(kvKey, JSON.stringify(cur));
        return json({ ok: true, count: Object.keys(cur).length });
      }
      if (body.bulk && typeof body.bulk === 'object' && !Array.isArray(body.bulk)) {
        const cur = (await env.PRICES.get(kvKey, 'json')) || {};
        for (const [k0, v] of Object.entries(body.bulk)) {
          const k = String(k0).trim().slice(0, 140);
          const p = Number(v);
          if (!k || !isFinite(p) || p < 0 || p > 1000000) continue;
          cur[k] = Math.round(p * 100) / 100;
        }
        if (Object.keys(cur).length > MAX_KEYS) return json({ error: 'too many saved prices' }, 400);
        await env.PRICES.put(kvKey, JSON.stringify(cur));
        return json({ ok: true, count: Object.keys(cur).length });
      }
      const key = typeof body.key === 'string' ? body.key.trim().slice(0, 140) : '';
      if (!key) return json({ error: 'missing key' }, 400);
      const prices = (await env.PRICES.get(kvKey, 'json')) || {};
      if (body.price === null) {
        delete prices[key];
      } else {
        const p = Number(body.price);
        if (!isFinite(p) || p < 0 || p > 1000000) return json({ error: 'bad price' }, 400);
        if (!(key in prices) && Object.keys(prices).length >= MAX_KEYS) return json({ error: 'too many saved prices' }, 400);
        prices[key] = Math.round(p * 100) / 100;
      }
      await env.PRICES.put(kvKey, JSON.stringify(prices));
      return json({ ok: true });
    }

    return json({ error: 'method not allowed' }, 405);
  },
};
